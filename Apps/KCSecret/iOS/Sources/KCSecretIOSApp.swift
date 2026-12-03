import CloudKit
import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import LocalAuthentication
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import UserNotifications
#if canImport(WatchConnectivity)
import WatchConnectivity
#endif

private extension ApprovalRequest {
    static func proxyAuthScopeDigest(domain: String, reason: String) -> String {
        SHA256.hash(data: Data("proxy_auth|\(domain)|\(reason)".utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    var hasValidProxyAuthScope: Bool {
        guard action == "proxy_auth" else { return true }
        guard keys.isEmpty, wrappedDEKs.isEmpty, macEphemeralPublicKey == nil,
              let domain, let reason, commandSummary == reason else { return false }
        return leaseScopeDigest == Self.proxyAuthScopeDigest(domain: domain, reason: reason)
    }
}

enum IOSAppTab: Int, Hashable {
    case vault = 0
    case approvals = 1
    case pairing = 2
}

enum StatusBannerKind: Equatable {
    case info
    case success
    case error

    var systemImage: String {
        switch self {
        case .info: return "info.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .error: return "exclamationmark.triangle.fill"
        }
    }

    var tint: Color {
        switch self {
        case .info: return .indigo
        case .success: return .green
        case .error: return .red
        }
    }

    var accessibilityPrefix: String {
        switch self {
        case .info: return "안내"
        case .success: return "완료"
        case .error: return "오류"
        }
    }
}

struct StatusBannerMessage: Equatable, Identifiable {
    let id = UUID()
    let kind: StatusBannerKind
    let text: String
}

struct IncomingMacApproval: Identifiable, Equatable {
    let id: UUID
    let macName: String
    let request: ApprovalRequest
    let challengeNonce: Data
    let macE2EEPublicKey: Data?
}

enum CrossDeviceProxyAuthState: Equatable {
    case idle
    case waiting(requestID: UUID, reason: String)
    case approved(deviceName: String, at: Date)
    case denied(reason: String)
    case failed(reason: String)
}

@MainActor
final class KCSecretIOSAppModel: ObservableObject {
    static weak var shared: KCSecretIOSAppModel?

    private enum DefaultsKey {
        static let deviceID = "kc_secret.ios.device_id"
        static let pairedMacName = "kc_secret.ios.paired_mac_name"
        static let pairedHostDNS = "kc_secret.ios.paired_host_dns"
        static let pairedAt = "kc_secret.ios.paired_at"
        static let cloudKitSyncEnabled = "kc_secret.ios.cloudkit_enabled"
    }

    @Published var isUnlocked: Bool = false
    @Published var selectedTab: IOSAppTab = .vault
    @Published var searchText: String = ""
    @Published var selectedTag: String? = nil
    @Published var records: [SecretRecordMetadata] = []
    @Published var incomingApprovals: [IncomingMacApproval] = []
    @Published var proxyAuthState: CrossDeviceProxyAuthState = .idle
    @Published var pairedDeviceName: String = UIDevice.current.name
    @Published var pairingLinkInput: String = ""
    @Published var pairingSASCode: String?
    @Published var parsedInvite: PairingInvitePayload?
    @Published var pairingErrorMessage: String?
    @Published var isDevicePaired: Bool = false
    @Published var pairedMacName: String?
    @Published var pairedHostDNS: String?
    @Published var pairedAt: Date?
    @Published var statusBanner: StatusBannerMessage?
    @Published var lastCopiedRecordID: UUID?
    @Published var cloudKitSyncEnabled: Bool = false {
        didSet {
            defaults.set(cloudKitSyncEnabled, forKey: DefaultsKey.cloudKitSyncEnabled)
            guard cloudKitSyncEnabled != oldValue else { return }
            if cloudKitSyncEnabled {
                refresh()
                syncVaultWithCloudKit(silent: true)
            } else {
                cancelProxyAuthRequest()
            }
            pushApprovalsToWatch()
        }
    }
    @Published var isSyncingVault: Bool = false
    @Published var lastVaultSyncAt: Date?
    @Published var lastSealedDropOutput: String?
    @Published var watchSupported: Bool = false
    @Published var watchPaired: Bool = false
    @Published var watchAppInstalled: Bool = false
    @Published var watchReachable: Bool = false
    @Published var watchLastSyncSummary: String?
    @Published var pushAuthorizationStatus: String = "확인 중"
    @Published var apnsRegistrationStatus: String = "등록 대기 중"
    @Published var isRefreshingApprovals: Bool = false
    @Published var pendingApprovalPromptFromPush: Bool = false

    private var hasPublishedTrustedDeviceThisSession: Bool = false
    private var hasRegisteredSubscriptionsThisSession = false
    private var isAuthenticatingFaceID: Bool = false
    private var pendingVaultSyncAfterCurrent = false
    private var pendingVaultForceUpload = false
    private var pendingVaultSyncCompletions: [@MainActor (Bool) -> Void] = []

    let masterKeyring: KeychainMasterKeyringStore
    let vault: EncryptedVaultStore
    let deviceKeyProvider: SecureEnclaveDeviceKeyProvider
    let cloudKitRelay: CloudKitPrivateDatabaseTransport
    let inMemoryRelay: InMemoryCloudKitTransport
    let deviceID: UUID
    private let defaults: UserDefaults
    private var clipboardClearTask: Task<Void, Never>?
    private var proxyAuthTask: Task<Void, Never>?
    #if canImport(WatchConnectivity)
    private lazy var watchBridge: IOSWatchConnectivityBridge = IOSWatchConnectivityBridge(owner: self)
    private var watchVaultSyncTimestamp: TimeInterval?
    #endif

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let accessGroup = KeychainMasterKeyringStore.resolveAccessGroup()
        let keyring = KeychainMasterKeyringStore(accessGroup: accessGroup, allowLocalOSSFallback: true)
        self.masterKeyring = keyring
        self.vault = EncryptedVaultStore(keyringStore: keyring)
        #if targetEnvironment(simulator)
        self.deviceKeyProvider = SecureEnclaveDeviceKeyProvider(accessGroup: accessGroup, allowSoftwareFallback: true)
        #else
        self.deviceKeyProvider = SecureEnclaveDeviceKeyProvider(accessGroup: accessGroup, allowSoftwareFallback: false)
        #endif
        self.cloudKitRelay = CloudKitPrivateDatabaseTransport()
        self.inMemoryRelay = InMemoryCloudKitTransport()
        self.cloudKitSyncEnabled = defaults.object(forKey: DefaultsKey.cloudKitSyncEnabled) as? Bool ?? true

        if let storedID = defaults.string(forKey: DefaultsKey.deviceID),
           let parsedUUID = UUID(uuidString: storedID) {
            self.deviceID = parsedUUID
        } else {
            let newID = UUID()
            defaults.set(newID.uuidString, forKey: DefaultsKey.deviceID)
            self.deviceID = newID
        }

        if let savedMac = defaults.string(forKey: DefaultsKey.pairedMacName), !savedMac.isEmpty {
            self.isDevicePaired = true
            self.pairedMacName = savedMac
            self.pairedHostDNS = defaults.string(forKey: DefaultsKey.pairedHostDNS)
            self.pairedAt = defaults.object(forKey: DefaultsKey.pairedAt) as? Date
        }

        Self.shared = self
        if let cachedAPNS = KCSecretIOSAppDelegate.cachedAPNSStatus {
            self.apnsRegistrationStatus = cachedAPNS
        }
        activateWatchConnectivity()
        configurePushNotifications(promptUser: true, reregisterSubscriptions: false)
        refresh()
        syncVaultWithCloudKit(silent: true)
        if KCSecretIOSAppDelegate.consumePendingOpenApprovalsFromPush() {
            openApprovalsFromNotification()
        }
    }

    var allTags: [String] {
        Array(Set(records.flatMap(\.tags))).sorted()
    }

    var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        if let build, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    var filteredRecords: [SecretRecordMetadata] {
        let needle = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return records.filter { meta in
            if let tag = selectedTag, !meta.tags.contains(tag) {
                return false
            }
            guard !needle.isEmpty else { return true }
            return meta.title.lowercased().contains(needle)
                || (meta.envKey?.lowercased().contains(needle) ?? false)
                || (meta.domain?.lowercased().contains(needle) ?? false)
                || (meta.username?.lowercased().contains(needle) ?? false)
                || meta.tags.contains(where: { $0.lowercased().contains(needle) })
        }
    }

    func setBanner(_ kind: StatusBannerKind, _ text: String) {
        statusBanner = StatusBannerMessage(kind: kind, text: text)
    }

    func dismissBanner() {
        statusBanner = nil
    }

    func refresh() {
        records = (try? vault.listRecords()) ?? []
        if cloudKitSyncEnabled {
            registerSilentSubscriptionsIfNeeded()
            refreshIncomingApprovals()
        }
    }

    private struct RelayEnvelopePayload: Codable, Sendable {
        let request: ApprovalRequest
        let challengeNonce: Data
        var dispatchedAt: Date? = nil
    }

    func refreshIncomingApprovals(
        manual: Bool = false,
        retryIfEmpty: Bool = false,
        completion: (@MainActor (Bool) -> Void)? = nil
    ) {
        let syncCloudKit = cloudKitSyncEnabled
        let transport: any CloudKitApprovalRelayTransport = syncCloudKit ? cloudKitRelay : inMemoryRelay
        let macTitle = pairedMacName ?? "Mac"
        let id = deviceID
        let devName = pairedDeviceName
        let provider = deviceKeyProvider
        let shouldPublishDevice = syncCloudKit && (manual || !hasPublishedTrustedDeviceThisSession)
        if shouldPublishDevice {
            hasPublishedTrustedDeviceThisSession = true
        }
        isRefreshingApprovals = true

        // Fetch pending requests immediately without blocking on TrustedDeviceKey write.
        Task.detached {
            do {
                let raws = try transport.fetchPendingApprovalRequests(since: nil)
                let dec = JSONDecoder()
                dec.dateDecodingStrategy = .iso8601
                let now = Date()
                let pending: [(item: IncomingMacApproval, payload: Data)] = raws.compactMap { raw in
                    guard let env = try? dec.decode(RelayEnvelopePayload.self, from: raw),
                          env.request.requesterDeviceID != id,
                          env.request.hasValidProxyAuthScope,
                          env.request.expiresAt > now
                    else { return nil }
                    let item = IncomingMacApproval(
                        id: env.request.id,
                        macName: env.request.action == "proxy_auth" ? env.request.domain ?? "다른 기기" : macTitle,
                        request: env.request,
                        challengeNonce: env.challengeNonce,
                        macE2EEPublicKey: env.request.macEphemeralPublicKey
                    )
                    return (item, raw)
                }
                let mapped = pending.map(\.item)
                await MainActor.run {
                    self.isRefreshingApprovals = false
                    self.incomingApprovals = mapped
                    self.pushApprovalsToWatch(rawEnvelopes: pending.map(\.payload))
                    if !mapped.isEmpty && self.pendingApprovalPromptFromPush {
                        self.selectedTab = .approvals
                        self.pendingApprovalPromptFromPush = false
                    }
                    if manual {
                        self.setBanner(.info, "CloudKit 대기 요청 \(mapped.count)건 확인 완료")
                    }
                    if !retryIfEmpty || !mapped.isEmpty {
                        completion?(true)
                    }
                }
                // CloudKit eventual consistency: when launched directly from an APNs push, retry once if empty.
                if retryIfEmpty && mapped.isEmpty {
                    try? await Task.sleep(for: .milliseconds(1200))
                    await MainActor.run {
                        self.refreshIncomingApprovals(manual: false, completion: completion)
                    }
                }
            } catch {
                await MainActor.run {
                    self.isRefreshingApprovals = false
                    if manual {
                        self.setBanner(.error, "승인 요청 조회 실패: \(error.localizedDescription)")
                    }
                    completion?(false)
                }
            }

            if shouldPublishDevice, let pubKey = try? provider.publicKeyX963() {
                let descriptor = DeviceKeyDescriptor(
                    deviceID: id,
                    deviceName: devName,
                    publicKeyX963: pubKey
                )
                try? transport.publishTrustedDevice(descriptor)
            }
        }
    }

    func requestProxyAuthFromOtherDevice(reason: String) {
        guard proxyAuthTask == nil, cloudKitSyncEnabled else { return }

        let trimmedReason = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedReason = trimmedReason.isEmpty ? "본인 확인 대리인증" : trimmedReason
        let requesterID = deviceID
        let deviceName = UIDevice.current.name
        let request = ApprovalRequest(
            keys: [],
            action: "proxy_auth",
            domain: deviceName,
            reason: cleanedReason,
            commandSummary: cleanedReason,
            callerProcess: deviceName,
            requiredAuthLevel: .standard,
            allowRemoteUnlock: true,
            preferRemoteUnlock: true,
            requesterDeviceID: requesterID,
            leaseScopeDigest: ApprovalRequest.proxyAuthScopeDigest(domain: deviceName, reason: cleanedReason),
            timeoutSeconds: 90
        )
        var nonceBytes = [UInt8](repeating: 0, count: 32)
        let nonceStatus = SecRandomCopyBytes(kSecRandomDefault, nonceBytes.count, &nonceBytes)
        guard nonceStatus == errSecSuccess else {
            let message = "대리인증 요청에 필요한 난수를 생성하지 못했습니다."
            proxyAuthState = .failed(reason: message)
            setBanner(.error, message)
            return
        }

        let envelope = RelayEnvelopePayload(
            request: request,
            challengeNonce: Data(nonceBytes),
            dispatchedAt: request.createdAt
        )
        proxyAuthState = .waiting(requestID: request.id, reason: cleanedReason)
        let transport = cloudKitRelay
        proxyAuthTask = Task.detached { [weak self] in
            var shouldDismiss = false
            defer {
                if shouldDismiss { try? transport.dismissApprovalRequest(requestID: request.id) }
            }
            let state: CrossDeviceProxyAuthState
            do {
                try Task.checkCancellation()
                let trustedDevices = try transport.fetchTrustedDevices().filter { $0.deviceID != requesterID }
                if trustedDevices.isEmpty {
                    state = .failed(reason: "CloudKit에 연결된 다른 신뢰 기기가 없습니다.")
                } else if Date() >= request.expiresAt {
                    state = .failed(reason: "대리인증 요청 시간이 초과되었습니다.")
                } else {
                    let encoder = JSONEncoder()
                    encoder.dateEncodingStrategy = .iso8601
                    let payload = try encoder.encode(envelope)
                    try Task.checkCancellation()
                    shouldDismiss = true
                    try transport.publishApprovalRequest(payload, requestID: request.id)
                    state = try await Self.waitForProxyAuthResponse(envelope, transport: transport, trustedDevices: trustedDevices)
                }
            } catch is CancellationError {
                return
            } catch RemoteApprovalVerificationError.expired {
                state = .failed(reason: "대리인증 요청 시간이 초과되었습니다.")
            } catch is RemoteApprovalVerificationError, is DecodingError {
                state = .failed(reason: "대리인증 응답의 서명 또는 요청 정보를 검증하지 못했습니다.")
            } catch {
                state = .failed(reason: "대리인증 요청 실패: \(error.localizedDescription)")
            }
            await self?.finishProxyAuthRequest(requestID: request.id, state: state)
        }
    }

    private nonisolated static func waitForProxyAuthResponse(
        _ envelope: RelayEnvelopePayload,
        transport: any CloudKitApprovalRelayTransport,
        trustedDevices: [DeviceKeyDescriptor]
    ) async throws -> CrossDeviceProxyAuthState {
        let request = envelope.request
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        while Date() < request.expiresAt {
            try Task.checkCancellation()
            if let response = try transport.fetchApprovalResponse(requestID: request.id) {
                try Task.checkCancellation()
                let signed = try decoder.decode(SignedRemoteApprovalResponse.self, from: response.data)
                func verify(using devices: [DeviceKeyDescriptor]) throws -> CrossDeviceProxyAuthState {
                    guard let device = devices.first(where: { $0.deviceID == signed.deviceID }) else {
                        throw RemoteApprovalVerificationError.unknownDevice(signed.deviceID)
                    }
                    let decision = try RemoteApprovalVerifier.verify(
                        response: signed,
                        expectedRequest: request,
                        expectedChallengeNonce: envelope.challengeNonce,
                        pairedDevice: device,
                        requireCanonicalDigest: true
                    )
                    if case let .approved(_, _, at, _) = decision {
                        return .approved(deviceName: device.deviceName, at: at)
                    }
                    return .denied(reason: "'\(device.deviceName)'에서 대리인증 요청을 거절했습니다.")
                }
                do {
                    return try verify(using: trustedDevices)
                } catch RemoteApprovalVerificationError.unknownDevice {
                    let refreshedDevices = try transport.fetchTrustedDevices().filter {
                        $0.deviceID != request.requesterDeviceID
                    }
                    try Task.checkCancellation()
                    return try verify(using: refreshedDevices)
                }
            }
            let remaining = request.expiresAt.timeIntervalSinceNow
            if remaining > 0 { try await Task.sleep(for: .seconds(min(1.5, remaining))) }
        }
        throw RemoteApprovalVerificationError.expired
    }

    func cancelProxyAuthRequest() {
        guard case .waiting = proxyAuthState else { return }
        proxyAuthTask?.cancel()
        proxyAuthTask = nil
        proxyAuthState = .idle
        setBanner(.info, "대리인증 요청을 취소했습니다.")
    }

    private func finishProxyAuthRequest(requestID: UUID, state: CrossDeviceProxyAuthState) {
        guard case let .waiting(currentID, _) = proxyAuthState, currentID == requestID else { return }
        proxyAuthTask = nil
        proxyAuthState = state
        switch state {
        case .approved(let deviceName, _):
            setBanner(.success, "'\(deviceName)'에서 대리인증이 완료되었습니다.")
        case .denied(let reason):
            setBanner(.info, reason)
        case .failed(let reason):
            setBanner(.error, reason)
        case .idle, .waiting:
            break
        }
    }

    func syncVaultWithCloudKit(
        silent: Bool = false,
        forceUploadAll: Bool = false,
        completion: (@MainActor (Bool) -> Void)? = nil
    ) {
        if !cloudKitSyncEnabled && silent {
            completion?(false)
            return
        }
        if isSyncingVault {
            pendingVaultSyncAfterCurrent = true
            pendingVaultForceUpload = pendingVaultForceUpload || forceUploadAll
            if let completion {
                pendingVaultSyncCompletions.append(completion)
            }
            return
        }

        isSyncingVault = true
        let syncCloudKit = cloudKitSyncEnabled
        let transport: any CloudKitApprovalRelayTransport = syncCloudKit ? cloudKitRelay : inMemoryRelay
        let id = deviceID
        let devName = pairedDeviceName
        let provider = deviceKeyProvider
        let shouldPublishDevice = syncCloudKit && (!silent || !hasPublishedTrustedDeviceThisSession)
        if shouldPublishDevice {
            hasPublishedTrustedDeviceThisSession = true
        }

        let sync = Task.detached { [vault] in
            if shouldPublishDevice, let pubKey = try? provider.publicKeyX963() {
                let descriptor = DeviceKeyDescriptor(deviceID: id, deviceName: devName, publicKeyX963: pubKey)
                try? transport.publishTrustedDevice(descriptor)
            }
            return try VaultCloudKitSyncEngine.synchronize(
                vault: vault,
                transport: transport,
                forceUploadAll: forceUploadAll
            )
        }
        Task { @MainActor in
            let result = await sync.result
            let succeeded: Bool
            switch result {
            case .success(let summary):
                records = (try? vault.listRecords()) ?? []
                lastVaultSyncAt = Date()
                if !silent {
                    setBanner(.success, "CloudKit E2EE 동기화 완료 (업로드 \(summary.uploadedCount) · 수신 \(summary.receivedCount))")
                }
                if syncCloudKit && (summary.uploadedCount > 0 || summary.receivedCount > 0) {
                    notifyWatchVaultSynced()
                }
                succeeded = true
            case .failure(let error):
                if !silent {
                    setBanner(.error, "CloudKit 동기화 오류: \(error.localizedDescription)")
                }
                succeeded = false
            }

            isSyncingVault = false
            if pendingVaultSyncAfterCurrent {
                let forceUpload = pendingVaultForceUpload
                let completions = pendingVaultSyncCompletions
                pendingVaultSyncAfterCurrent = false
                pendingVaultForceUpload = false
                pendingVaultSyncCompletions.removeAll()
                syncVaultWithCloudKit(silent: true, forceUploadAll: forceUpload) { result in
                    for completion in completions {
                        completion(result)
                    }
                }
            }
            completion?(succeeded)
        }
    }

    func syncVaultWithCloudKitAsync(silent: Bool = false) async {
        await withCheckedContinuation { continuation in
            syncVaultWithCloudKit(silent: silent) { _ in continuation.resume() }
        }
    }

    /// Creates a standalone 1-time E2EE Sealed Drop directly from iPhone even when the Mac is offline.
    func createOfflineSealedDrop(
        for record: SecretRecordMetadata,
        recipientHint: String? = nil,
        ttlSeconds: Int = 300
    ) {
        authenticateWithFaceID(reason: "'\(record.title)' 1회용 E2EE Sealed Drop 생성") {
            do {
                guard let secret = try self.vault.get(name: record.primaryLookupName) else {
                    self.setBanner(.error, "시크릿 항목을 찾을 수 없습니다.")
                    return
                }
                var secretData = Data(secret.utf8)
                defer { MemoryZeroizer.zeroize(&secretData) }

                let dropID = UUID()
                let expiresAt = Date().addingTimeInterval(TimeInterval(ttlSeconds))
                var (dropKey, ciphertext, _) = try SealedDropCrypto.sealForLink(
                    plaintext: secretData,
                    dropID: dropID,
                    expiresAt: expiresAt,
                    recipientHint: recipientHint
                )
                defer { MemoryZeroizer.zeroize(&dropKey) }

                let fragment = SealedDropCrypto.base64URLEncode(dropKey)
                let baseHost = self.pairedHostDNS.flatMap { $0.isEmpty ? nil : "https://\($0)" } ?? "https://kc-secret.local"
                let url = "\(baseHost)/drop/\(dropID.uuidString.lowercased())#k=\(fragment)"
                let summary = "URL: \(url)\nCiphertext(\(ciphertext.count)B): \(ciphertext.base64EncodedString().prefix(24))..."
                self.lastSealedDropOutput = url
                UIPasteboard.general.string = url
                self.setBanner(.success, "오프라인 1회용 Sealed Drop 생성 완료 · 클립보드에 복사되었습니다.\n\(summary)")
            } catch {
                self.setBanner(.error, "Sealed Drop 생성 실패: \(error.localizedDescription)")
            }
        }
    }

    func authenticateWithFaceID(reason: String, onSuccess: @escaping @MainActor () -> Void) {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            #if targetEnvironment(simulator)
            onSuccess()
            #else
            self.isUnlocked = false
            self.setBanner(.error, error?.localizedDescription ?? "Face ID 또는 기기 암호 인증을 사용할 수 없어 잠금을 유지합니다.")
            #endif
            return
        }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, err in
            Task { @MainActor in
                self.isAuthenticatingFaceID = false
                if ok {
                    onSuccess()
                } else {
                    self.setBanner(.error, err?.localizedDescription ?? "인증이 취소되었습니다. 다시 시도해 주세요.")
                }
            }
        }
    }

    func unlock() {
        guard !isUnlocked, !isAuthenticatingFaceID else { return }
        isAuthenticatingFaceID = true
        let reason = pendingApprovalPromptFromPush
            ? "Mac 보안 승인 요청 확인 및 잠금 해제"
            : "kc-secret 보관함 잠금 해제"
        authenticateWithFaceID(reason: reason) {
            self.isAuthenticatingFaceID = false
            self.isUnlocked = true
            self.statusBanner = nil
            if self.pendingApprovalPromptFromPush {
                self.selectedTab = .approvals
                self.refreshIncomingApprovals(manual: false, retryIfEmpty: true)
            } else {
                self.refresh()
            }
            self.syncVaultWithCloudKit(silent: true)
        }
    }

    func lock() {
        isUnlocked = false
        lastCopiedRecordID = nil
        lastSealedDropOutput = nil
        masterKeyring.evictCachedKeys()
        UIPasteboard.general.items = []
    }

    @discardableResult
    func saveSecret(
        title: String,
        envKey: String,
        secretValue: String,
        domain: String = "",
        username: String = "",
        tagsRaw: String,
        notes: String,
        authLevel: SecretAuthLevel,
        oneTime: Bool,
        preservingID: UUID? = nil
    ) -> Result<SecretRecordMetadata, Error> {
        let cleanedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedEnv = envKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedDomain = cleanedDomain.isEmpty
            ? nil
            : (WebDomainPolicy.normalizeDomain(cleanedDomain, extractFromURL: true) ?? cleanedDomain.lowercased())
        let cleanedUsername = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let tags = tagsRaw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let resolvedTitle = cleanedTitle.isEmpty ? cleanedEnv : cleanedTitle
        do {
            let saved = try vault.putRecord(
                title: resolvedTitle,
                envKey: cleanedEnv.isEmpty ? nil : cleanedEnv,
                secret: secretValue,
                domain: normalizedDomain,
                username: cleanedUsername.isEmpty ? nil : cleanedUsername,
                tags: tags,
                notes: notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : notes,
                policy: SecretPolicy(oneTime: oneTime, authLevel: authLevel),
                preservingID: preservingID
            )
            setBanner(.success, "'\(resolvedTitle)' 항목을 보관함에 저장했습니다.")
            refresh()
            syncVaultWithCloudKit(silent: true)
            return .success(saved)
        } catch {
            return .failure(error)
        }
    }

    func updateRecordMetadata(
        existing: SecretRecordMetadata,
        title: String,
        envKey: String,
        newSecretValue: String,
        domain: String,
        username: String,
        tagsRaw: String,
        notes: String,
        authLevel: SecretAuthLevel,
        oneTime: Bool
    ) -> String? {
        let secretToStore: String
        if !newSecretValue.isEmpty {
            secretToStore = newSecretValue
        } else if let currentSecret = try? vault.get(name: existing.primaryLookupName) {
            secretToStore = currentSecret
        } else {
            return "기존 시크릿 값을 불러오지 못했습니다. 새 값을 입력해 저장해 주세요."
        }

        let result = saveSecret(
            title: title,
            envKey: envKey,
            secretValue: secretToStore,
            domain: domain,
            username: username,
            tagsRaw: tagsRaw,
            notes: notes,
            authLevel: authLevel,
            oneTime: oneTime,
            preservingID: existing.id
        )
        switch result {
        case .success:
            return nil
        case .failure(let error):
            return "저장하지 못했습니다: \(error.localizedDescription)"
        }
    }

    /// Saves a domain-bound web credential. Returns `nil` on success or an inline Korean error string on failure.
    func saveWebCredential(
        domainInput: String,
        username: String,
        password: String,
        keyName: String,
        title: String,
        authLevel: SecretAuthLevel
    ) -> String? {
        guard let normalizedDomain = WebDomainPolicy.normalizeDomain(domainInput, extractFromURL: true) else {
            return "올바른 웹사이트 주소를 입력해 주세요. (예: news.hada.io)"
        }
        let cleanedKey = keyName.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedKey = cleanedKey.isEmpty
            ? WebDomainPolicy.suggestedPasswordKeyName(for: normalizedDomain)
            : cleanedKey
        guard KeyNameValidator.isValid(resolvedKey) else {
            return "키 이름 '\(resolvedKey)' 형식이 올바르지 않습니다. 영문, 숫자, 밑줄(_)만 사용할 수 있습니다."
        }
        let cleanedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "\(normalizedDomain) 로그인"
            : title.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            _ = try vault.putRecord(
                title: resolvedTitle,
                envKey: resolvedKey,
                secret: password,
                domain: normalizedDomain,
                username: cleanedUser.isEmpty ? nil : cleanedUser,
                tags: ["web", normalizedDomain],
                notes: "iCloud 암호 자동 완성으로 등록된 웹 로그인",
                policy: SecretPolicy(oneTime: false, authLevel: authLevel)
            )
            setBanner(.success, "'\(normalizedDomain)' 웹 로그인을 보관함에 저장했습니다.")
            refresh()
            syncVaultWithCloudKit(silent: true)
            return nil
        } catch {
            return "저장하지 못했습니다: \(error.localizedDescription)"
        }
    }

    func deleteRecord(_ record: SecretRecordMetadata) {
        do {
            _ = try vault.delete(name: record.primaryLookupName)
            setBanner(.info, "'\(record.title)' 항목을 삭제했습니다.")
            refresh()
            syncVaultWithCloudKit(silent: true)
        } catch {
            setBanner(.error, "삭제하지 못했습니다: \(error.localizedDescription)")
        }
    }

    func copySecretWithAutoClear(_ record: SecretRecordMetadata, onCopied: (@MainActor () -> Void)? = nil) {
        authenticateWithFaceID(reason: "'\(record.title)' 값을 클립보드에 복사") {
            guard let secret = try? self.vault.get(name: record.primaryLookupName) else {
                self.setBanner(.error, "항목 값을 불러오지 못했습니다.")
                return
            }
            UIPasteboard.general.setItems(
                [[UTType.utf8PlainText.identifier: secret]],
                options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(30)]
            )
            self.lastCopiedRecordID = record.id
            self.setBanner(.success, "'\(record.title)' 복사됨 (30초 후 클립보드 자동 삭제)")
            onCopied?()
            self.clipboardClearTask?.cancel()
            self.clipboardClearTask = Task {
                try? await Task.sleep(for: .seconds(30))
                if !Task.isCancelled {
                    await MainActor.run {
                        if self.lastCopiedRecordID == record.id {
                            self.lastCopiedRecordID = nil
                        }
                    }
                }
            }
        }
    }

    func respondToApproval(
        _ item: IncomingMacApproval,
        action: RemoteApprovalAction,
        newSecret: String? = nil
    ) {
        guard item.request.requesterDeviceID != deviceID,
              item.request.hasValidProxyAuthScope,
              item.request.expiresAt > Date() else { return }
        authenticateWithFaceID(reason: item.request.displayReason) {
            guard item.request.expiresAt > Date() else {
                self.setBanner(.info, "이미 만료된 요청입니다.")
                return
            }
            let transport: any CloudKitApprovalRelayTransport = self.cloudKitSyncEnabled ? self.cloudKitRelay : self.inMemoryRelay
            let deviceClass: AppleDeviceClass = UIDevice.current.userInterfaceIdiom == .pad ? .iPad : .iPhone
            do {
                var sealedBox: E2EESealedBox?
                if action == .submitSecret, let secret = newSecret, let macPK = item.macE2EEPublicKey {
                    let payload = try JSONSerialization.data(withJSONObject: ["secret": secret])
                    sealedBox = try E2EEChannelCrypto.sealForPeerBound(
                        plaintext: payload,
                        recipientPublicKeyData: macPK,
                        contextInfo: Data("kc-secret-ios-handoff-v3".utf8),
                        aad: Data(item.request.id.uuidString.utf8)
                    )
                }

                // Zero-Key-When-Locked: unwrap ONLY the requested DEKs and seal via HPKE to Mac's ephemeral X25519 key.
                var hpkeBoxes: [HPKEDEKBox]? = nil
                if action == .approve || action == .approveForSession,
                   let macEphemeralPub = item.request.macEphemeralPublicKey,
                   !item.request.wrappedDEKs.isEmpty {
                    let digest = CanonicalRequestDigest.compute(for: item.request, challengeNonce: item.challengeNonce)
                    var sealedList: [HPKEDEKBox] = []
                    for desc in item.request.wrappedDEKs {
                        guard var rawDEK = try self.vault.unwrapDEK(for: desc.recordID, descriptor: desc) else {
                            continue
                        }
                        defer { MemoryZeroizer.zeroize(&rawDEK) }
                        let box = try HPKEDEKCrypto.sealDEK(
                            dekData: rawDEK,
                            recordID: desc.recordID,
                            masterKeyID: desc.masterKeyID,
                            macEphemeralPublicKey: macEphemeralPub,
                            requestDigest: digest,
                            responderDeviceID: self.deviceID
                        )
                        sealedList.append(box)
                    }
                    if !sealedList.isEmpty {
                        hpkeBoxes = sealedList
                    }
                }

                let signedResponse = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
                    for: item.request,
                    deviceID: self.deviceID,
                    deviceClass: deviceClass,
                    action: action,
                    challengeNonce: item.challengeNonce,
                    encryptedSecret: sealedBox,
                    unwrappedDEKs: hpkeBoxes,
                    using: self.deviceKeyProvider
                )
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                let payloadData = try encoder.encode(signedResponse)

                Task.detached {
                    do {
                        _ = try transport.commitApprovalResponseCAS(
                            requestID: item.request.id,
                            responseData: payloadData,
                            expectedChangeTag: nil
                        )
                        await MainActor.run {
                            self.incomingApprovals.removeAll { $0.id == item.id }
                            self.pushApprovalsToWatch()
                            let actionLabel: String
                            switch action {
                            case .approve: actionLabel = "승인"
                            case .approveForSession: actionLabel = "단기 세션 허용"
                            case .deny: actionLabel = "거절"
                            case .submitSecret: actionLabel = "새 값 전송"
                            }
                            self.setBanner(.success, "\(item.macName)에 '\(actionLabel)' 서명 응답을 안전하게 커밋했습니다.")
                        }
                    } catch CloudKitTransportError.serverRecordChanged {
                        await MainActor.run {
                            self.incomingApprovals.removeAll { $0.id == item.id }
                            self.pushApprovalsToWatch()
                            self.setBanner(.info, "다른 기기에서 먼저 응답하여 요청이 자동 종료되었습니다.")
                        }
                    } catch {
                        await MainActor.run {
                            self.setBanner(.error, "응답 전송 실패: \(error.localizedDescription)")
                        }
                    }
                }
            } catch {
                self.setBanner(.error, "서명 또는 DEK 봉인 실패: \(error.localizedDescription)")
            }
        }
    }

    func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == PairingInviteCodec.scheme else { return }
        selectedTab = .pairing
        applyPairingLink(url.absoluteString)
    }

    func previewPairingSAS() {
        applyPairingLink(pairingLinkInput)
    }

    func applyPairingLink(_ rawLink: String) {
        pairingLinkInput = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        pairingErrorMessage = nil
        do {
            let invite = try PairingInviteCodec.decode(pairingLinkInput)
            parsedInvite = invite
            let iosPubKey = try deviceKeyProvider.publicKeyX963()
            let rawSAS = try invite.computeBilateralSAS(iosPublicKey: iosPubKey)
            let formattedSAS = PairingInviteCodec.formatSAS(rawSAS)
            pairingSASCode = formattedSAS
            setBanner(.info, "Mac에 이 기기의 P-256 공개키를 등록하고 6자리 양방향 코드(\(formattedSAS))가 일치하는지 확인하세요.")
        } catch let error as PairingInviteParseError {
            parsedInvite = nil
            pairingSASCode = nil
            pairingErrorMessage = error.userMessage
        } catch {
            parsedInvite = nil
            pairingSASCode = nil
            pairingErrorMessage = "초대 링크를 처리하는 중 오류가 발생했습니다: \(error.localizedDescription)"
        }
    }

    func pastePairingLinkFromClipboard() {
        guard let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty
        else {
            pairingErrorMessage = "클립보드에 복사된 초대 링크가 없습니다. Mac에서 [초대 링크 복사]를 누른 뒤 다시 시도해 주세요."
            return
        }
        applyPairingLink(text)
    }

    func confirmPairingWithFaceID() {
        guard let invite = parsedInvite else {
            pairingErrorMessage = "먼저 QR 코드를 스캔하거나 초대 링크를 입력해 주세요."
            return
        }
        if invite.isExpired() {
            parsedInvite = nil
            pairingSASCode = nil
            pairingErrorMessage = PairingInviteParseError.expired(expiredAt: invite.expiresAt).userMessage
            return
        }
        authenticateWithFaceID(reason: "\(invite.hostDisplayName)와(과) 기기 연결 완료") {
            do {
                _ = try self.deviceKeyProvider.publicKeyX963()
                let now = Date()
                self.isDevicePaired = true
                self.pairedMacName = invite.hostDisplayName
                self.pairedHostDNS = invite.hostDNSName
                self.pairedAt = now
                self.defaults.set(invite.hostDisplayName, forKey: DefaultsKey.pairedMacName)
                self.defaults.set(invite.hostDNSName, forKey: DefaultsKey.pairedHostDNS)
                self.defaults.set(now, forKey: DefaultsKey.pairedAt)
                self.pairingErrorMessage = nil
                self.parsedInvite = nil
                self.pairingSASCode = nil
                self.pairingLinkInput = ""
                self.setBanner(.success, "'\(invite.hostDisplayName)' 등록이 완료되었습니다.")
            } catch {
                self.pairingErrorMessage = "기기 보안 키 등록 실패: \(error.localizedDescription)"
            }
        }
    }

    func disconnectPairedMac() {
        let previousName = pairedMacName ?? "Mac"
        isDevicePaired = false
        pairedMacName = nil
        pairedHostDNS = nil
        pairedAt = nil
        defaults.removeObject(forKey: DefaultsKey.pairedMacName)
        defaults.removeObject(forKey: DefaultsKey.pairedHostDNS)
        defaults.removeObject(forKey: DefaultsKey.pairedAt)
        clearPairingDraft()
        setBanner(.info, "'\(previousName)' 연결을 해제했습니다.")
    }

    func clearPairingDraft() {
        pairingLinkInput = ""
        parsedInvite = nil
        pairingSASCode = nil
        pairingErrorMessage = nil
    }

    // MARK: - Apple Watch Integration (WatchConnectivity)

    private func activateWatchConnectivity() {
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported() else {
            watchSupported = false
            return
        }
        watchSupported = true
        let session = WCSession.default
        session.delegate = watchBridge
        session.activate()
        updateWatchSessionState(
            paired: session.isPaired,
            installed: session.isWatchAppInstalled,
            reachable: session.isReachable
        )
        #endif
    }

    fileprivate func updateWatchSessionState(paired: Bool, installed: Bool, reachable: Bool) {
        watchPaired = paired
        watchAppInstalled = installed
        watchReachable = reachable
        if installed {
            pushApprovalsToWatch()
        }
    }

    func syncWithWatchNow() {
        refreshIncomingApprovals(manual: false)
        pushApprovalsToWatch()
        if !watchSupported {
            setBanner(.info, "이 기기에서는 Apple Watch 연결을 지원하지 않습니다.")
        } else if !watchPaired {
            setBanner(.info, "페어링된 Apple Watch가 없습니다.")
        } else if !watchAppInstalled {
            setBanner(.info, "Apple Watch에 KCSecretWatch 앱 설치가 진행 중이거나 아직 설치되지 않았습니다.")
        } else {
            watchLastSyncSummary = "동기화 전송 (\(Date().formatted(date: .omitted, time: .shortened)))"
            setBanner(.success, "Apple Watch와 대기 요청(\(incomingApprovals.count)건) 및 설정을 동기화했습니다.")
        }
    }

    private func notifyWatchVaultSynced() {
        #if canImport(WatchConnectivity)
        guard let lastVaultSyncAt else { return }
        watchVaultSyncTimestamp = lastVaultSyncAt.timeIntervalSince1970
        pushApprovalsToWatch()
        #endif
    }

    func pushApprovalsToWatch(rawEnvelopes: [Data]? = nil) {
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported() else { return }
        let session = WCSession.default
        guard session.activationState == .activated, session.isPaired, session.isWatchAppInstalled else { return }

        let payloads: [Data]
        if let rawEnvelopes {
            payloads = rawEnvelopes
        } else {
            let enc = JSONEncoder()
            enc.dateEncodingStrategy = .iso8601
            payloads = incomingApprovals.compactMap { item in
                try? enc.encode(RelayEnvelopePayload(request: item.request, challengeNonce: item.challengeNonce))
            }
        }

        var context: [String: Any] = [
            "type": "ios_sync_state",
            "cloudkit_enabled": cloudKitSyncEnabled,
            "pending_envelopes": payloads,
            "updated_at": Date().timeIntervalSince1970,
        ]
        if let watchVaultSyncTimestamp {
            context["vaultSyncTimestamp"] = watchVaultSyncTimestamp
        }
        try? session.updateApplicationContext(context)
        if session.isReachable {
            session.sendMessage(context, replyHandler: nil, errorHandler: nil)
        }
        #endif
    }

    fileprivate func handleWatchPayload(
        type: String,
        deviceIDString: String?,
        deviceName: String?,
        publicKeyB64: String?,
        requestIDString: String?,
        responseData: Data?,
        needsRelay: Bool
    ) {
        switch type {
        case "watch_register_device":
            guard let idStr = deviceIDString,
                  let watchID = UUID(uuidString: idStr),
                  let pubB64 = publicKeyB64,
                  let pubData = Data(base64Encoded: pubB64)
            else { return }
            let name = deviceName ?? "Apple Watch"
            let syncCloudKit = cloudKitSyncEnabled
            let transport: any CloudKitApprovalRelayTransport = syncCloudKit ? cloudKitRelay : inMemoryRelay
            Task.detached {
                if syncCloudKit {
                    let descriptor = DeviceKeyDescriptor(
                        deviceID: watchID,
                        deviceName: name,
                        publicKeyX963: pubData
                    )
                    try? transport.publishTrustedDevice(descriptor)
                }
                await MainActor.run {
                    self.watchLastSyncSummary = "\(name) 신뢰 키 동기화됨 (\(Date().formatted(date: .omitted, time: .shortened)))"
                }
            }

        case "watch_approval_response":
            if let reqStr = requestIDString, let reqID = UUID(uuidString: reqStr) {
                incomingApprovals.removeAll { $0.id == reqID }
                watchLastSyncSummary = "Watch 응답 수신 (\(Date().formatted(date: .omitted, time: .shortened)))"
                if needsRelay, let responseData {
                    let transport: any CloudKitApprovalRelayTransport = cloudKitSyncEnabled ? cloudKitRelay : inMemoryRelay
                    Task.detached {
                        _ = try? transport.commitApprovalResponseCAS(
                            requestID: reqID,
                            responseData: responseData,
                            expectedChangeTag: nil
                        )
                    }
                }
            }

        case "watch_request_sync":
            refreshIncomingApprovals(manual: false)

        default:
            break
        }
    }

    // MARK: - APNs Push Notifications & CloudKit Subscriptions

    private func registerSilentSubscriptionsIfNeeded(force: Bool = false) {
        guard cloudKitSyncEnabled, force || !hasRegisteredSubscriptionsThisSession else { return }
        hasRegisteredSubscriptionsThisSession = true
        Task.detached { [cloudKitRelay] in
            try? cloudKitRelay.registerSilentSubscriptions()
        }
    }

    func configurePushNotifications(promptUser: Bool, reregisterSubscriptions: Bool = true) {
        let center = UNUserNotificationCenter.current()

        let registerRemoteAndSubscriptions: @MainActor () -> Void = {
            UIApplication.shared.registerForRemoteNotifications()
            self.registerSilentSubscriptionsIfNeeded(force: reregisterSubscriptions)
        }

        if promptUser {
            center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
                Task { @MainActor in
                    self.pushAuthorizationStatus = granted ? "허용됨" : "거부됨 (설정에서 알림 허용 필요)"
                    registerRemoteAndSubscriptions()
                }
            }
        } else {
            center.getNotificationSettings { settings in
                let label: String
                switch settings.authorizationStatus {
                case .authorized, .provisional, .ephemeral: label = "허용됨"
                case .denied: label = "거부됨 (설정에서 알림 허용 필요)"
                case .notDetermined: label = "권한 요청 전"
                @unknown default: label = "알 수 없음"
                }
                Task { @MainActor in
                    self.pushAuthorizationStatus = label
                    registerRemoteAndSubscriptions()
                }
            }
        }
    }

    func openApprovalsFromNotification() {
        pendingApprovalPromptFromPush = true
        selectedTab = .approvals
        refreshIncomingApprovals(manual: false, retryIfEmpty: true)
        if !isUnlocked {
            unlock()
        }
    }
}

final class KCSecretIOSAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    @MainActor private static var pendingOpenApprovalsFromPush: Bool = false
    @MainActor static var cachedAPNSStatus: String?

    @MainActor static func consumePendingOpenApprovalsFromPush() -> Bool {
        let pending = pendingOpenApprovalsFromPush
        pendingOpenApprovalsFromPush = false
        return pending
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        application.registerForRemoteNotifications()
        return true
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        let prefix = deviceToken.prefix(4).map { String(format: "%02x", $0) }.joined()
        let status = "APNs 등록됨 (\(prefix)…)"
        Self.cachedAPNSStatus = status
        KCSecretIOSAppModel.shared?.apnsRegistrationStatus = status
    }

    func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        let status = "APNs 오류: \(error.localizedDescription)"
        Self.cachedAPNSStatus = status
        KCSecretIOSAppModel.shared?.apnsRegistrationStatus = status
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        let kind = CloudKitNotificationRouter.classify(userInfo: userInfo)
        let isDismissal = kind == .approvalRelayChanged
            && CKNotification(fromRemoteNotificationDictionary: userInfo)?.subscriptionID == "kc-secret-approval-dismiss-silent-v4"
        guard let model = KCSecretIOSAppModel.shared else {
            if isDismissal {
                UNUserNotificationCenter.current().removeAllDeliveredNotifications()
            }
            completionHandler(.noData)
            return
        }

        switch kind {
        case .vaultChanged:
            model.syncVaultWithCloudKit(silent: true) { succeeded in
                completionHandler(succeeded ? .newData : .failed)
            }
        case .approvalRelayChanged:
            model.refreshIncomingApprovals(manual: false, retryIfEmpty: true) { succeeded in
                if isDismissal || (succeeded && model.incomingApprovals.isEmpty) {
                    UNUserNotificationCenter.current().removeAllDeliveredNotifications()
                }
                completionHandler(.newData)
            }
        case .unknown:
            Task { @MainActor in
                let approvals = Task { @MainActor in
                    await withCheckedContinuation { continuation in
                        model.refreshIncomingApprovals(manual: false) { _ in continuation.resume() }
                    }
                }
                await model.syncVaultWithCloudKitAsync(silent: true)
                await approvals.value
                completionHandler(.newData)
            }
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor in
            KCSecretIOSAppModel.shared?.refreshIncomingApprovals(manual: false, retryIfEmpty: true)
        }
        completionHandler([.banner, .sound, .list])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        Task { @MainActor in
            if let model = KCSecretIOSAppModel.shared {
                model.openApprovalsFromNotification()
            } else {
                Self.pendingOpenApprovalsFromPush = true
            }
        }
        completionHandler()
    }
}

#if canImport(WatchConnectivity)
private final class IOSWatchConnectivityBridge: NSObject, WCSessionDelegate, @unchecked Sendable {
    private weak var owner: KCSecretIOSAppModel?

    init(owner: KCSecretIOSAppModel) {
        self.owner = owner
        super.init()
    }

    func session(
        _ session: WCSession,
        activationDidCompleteWith activationState: WCSessionActivationState,
        error: Error?
    ) {
        let paired = session.isPaired
        let installed = session.isWatchAppInstalled
        let reachable = session.isReachable
        Task { @MainActor [weak owner] in
            owner?.updateWatchSessionState(paired: paired, installed: installed, reachable: reachable)
        }
    }

    func sessionDidBecomeInactive(_ session: WCSession) {}

    func sessionDidDeactivate(_ session: WCSession) {
        session.activate()
    }

    func sessionWatchStateDidChange(_ session: WCSession) {
        let paired = session.isPaired
        let installed = session.isWatchAppInstalled
        let reachable = session.isReachable
        Task { @MainActor [weak owner] in
            owner?.updateWatchSessionState(paired: paired, installed: installed, reachable: reachable)
        }
    }

    func sessionReachabilityDidChange(_ session: WCSession) {
        let paired = session.isPaired
        let installed = session.isWatchAppInstalled
        let reachable = session.isReachable
        Task { @MainActor [weak owner] in
            owner?.updateWatchSessionState(paired: paired, installed: installed, reachable: reachable)
        }
    }

    func session(_ session: WCSession, didReceiveMessage message: [String: Any]) {
        forward(message)
    }

    func session(_ session: WCSession, didReceiveUserInfo userInfo: [String: Any] = [:]) {
        forward(userInfo)
    }

    private func forward(_ payload: [String: Any]) {
        guard let type = payload["type"] as? String else { return }
        let deviceIDString = payload["deviceID"] as? String
        let deviceName = payload["deviceName"] as? String
        let publicKeyB64 = payload["publicKeyB64"] as? String
        let requestIDString = payload["requestID"] as? String
        let responseData = payload["responseData"] as? Data
        let needsRelay = payload["needsRelay"] as? Bool ?? false
        Task { @MainActor [weak owner] in
            owner?.handleWatchPayload(
                type: type,
                deviceIDString: deviceIDString,
                deviceName: deviceName,
                publicKeyB64: publicKeyB64,
                requestIDString: requestIDString,
                responseData: responseData,
                needsRelay: needsRelay
            )
        }
    }
}
#endif

@main
struct KCSecretIOSApp: App {
    @UIApplicationDelegateAdaptor(KCSecretIOSAppDelegate.self) private var appDelegate
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model = KCSecretIOSAppModel()

    var body: some Scene {
        WindowGroup {
            Group {
                if !model.isUnlocked {
                    LockScreenView(model: model)
                } else {
                    TabView(selection: $model.selectedTab) {
                        IOSVaultView(model: model)
                            .tabItem { Label("보관함", systemImage: "key.fill") }
                            .tag(IOSAppTab.vault)

                        ApprovalInboxView(model: model)
                            .tabItem { Label("승인", systemImage: "checkmark.shield.fill") }
                            .badge(model.incomingApprovals.count)
                            .tag(IOSAppTab.approvals)

                        PairingSettingsView(model: model)
                            .tabItem { Label("Mac 연결", systemImage: "qrcode") }
                            .tag(IOSAppTab.pairing)
                    }
                }
            }
            .onOpenURL { url in
                model.handleIncomingURL(url)
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase == .active {
                    if model.lastVaultSyncAt.map({ Date().timeIntervalSince($0) >= 3 }) ?? true {
                        model.syncVaultWithCloudKit(silent: true)
                    }
                    if KCSecretIOSAppDelegate.consumePendingOpenApprovalsFromPush() {
                        model.openApprovalsFromNotification()
                    } else if model.cloudKitSyncEnabled {
                        model.refreshIncomingApprovals(manual: false)
                    }
                }
            }
            .onChange(of: model.selectedTab) { _, tab in
                if tab == .vault, model.lastVaultSyncAt.map({ Date().timeIntervalSince($0) > 10 }) ?? true {
                    model.syncVaultWithCloudKit(silent: true)
                }
            }
        }
    }
}

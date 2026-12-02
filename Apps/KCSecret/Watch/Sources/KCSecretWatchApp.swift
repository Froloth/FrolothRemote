import CloudKit
import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import SwiftUI
import UserNotifications
#if canImport(WatchConnectivity)
import WatchConnectivity
#endif
#if canImport(WatchKit)
import WatchKit
#endif

struct WatchPendingApproval: Identifiable, Equatable {
    let id: UUID
    let request: ApprovalRequest
    let challengeNonce: Data
}

@MainActor
final class KCSecretWatchModel: NSObject, ObservableObject {
    static weak var shared: KCSecretWatchModel?

    private enum DefaultsKey {
        static let deviceID = "kc_secret.watch.device_id"
        static let allowHighRisk = "kc_secret.watch.allow_high_risk"
        static let cloudKitEnabled = "kc_secret.watch.cloudkit_enabled"
    }

    @Published var pendingApprovals: [WatchPendingApproval] = []
    @Published var allowWatchHighRiskApprovals: Bool = false {
        didSet { UserDefaults.standard.set(allowWatchHighRiskApprovals, forKey: DefaultsKey.allowHighRisk) }
    }
    @Published var cloudKitEnabled: Bool = false {
        didSet {
            UserDefaults.standard.set(cloudKitEnabled, forKey: DefaultsKey.cloudKitEnabled)
            if cloudKitEnabled && !oldValue {
                syncVaultWithCloudKit()
            }
        }
    }
    @Published var companionReachable: Bool = false
    @Published var statusMessage: String?

    private var isSyncingVault = false
    private var pendingVaultSyncAfterCurrent = false
    private var isRegisteringSilentSubscriptions = false
    private var hasRegisteredSilentSubscriptions = false
    private var lastCompanionVaultSyncTimestamp: TimeInterval = 0
    private var hasPublishedTrustedDeviceThisSession = false
    private var hasSentWatchIdentityToCompanionThisSession = false

    let deviceID: UUID
    let masterKeyring: KeychainMasterKeyringStore
    let vault: EncryptedVaultStore
    let deviceKeyProvider: SecureEnclaveDeviceKeyProvider
    let cloudKitRelay: CloudKitPrivateDatabaseTransport
    let inMemoryRelay: InMemoryCloudKitTransport

    var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        if let build, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    override init() {
        if let raw = UserDefaults.standard.string(forKey: DefaultsKey.deviceID),
           let id = UUID(uuidString: raw) {
            self.deviceID = id
        } else {
            let newID = UUID()
            UserDefaults.standard.set(newID.uuidString, forKey: DefaultsKey.deviceID)
            self.deviceID = newID
        }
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
        self.allowWatchHighRiskApprovals = UserDefaults.standard.bool(forKey: DefaultsKey.allowHighRisk)
        self.cloudKitEnabled = UserDefaults.standard.object(forKey: DefaultsKey.cloudKitEnabled) as? Bool ?? true

        super.init()
        Self.shared = self
        activateWatchConnectivity()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        syncVaultWithCloudKit()
    }

    private func registerSilentSubscriptionsIfNeeded() {
        guard !hasRegisteredSilentSubscriptions, !isRegisteringSilentSubscriptions else { return }
        isRegisteringSilentSubscriptions = true
        let registration = Task.detached { [cloudKitRelay] in
            try cloudKitRelay.registerSilentSubscriptions()
        }
        Task { @MainActor in
            if case .success = await registration.result {
                hasRegisteredSilentSubscriptions = true
            }
            isRegisteringSilentSubscriptions = false
        }
    }

    func syncVaultWithCloudKit(completion: (@MainActor (Bool) -> Void)? = nil) {
        guard cloudKitEnabled else {
            completion?(false)
            return
        }
        registerSilentSubscriptionsIfNeeded()
        guard !isSyncingVault else {
            pendingVaultSyncAfterCurrent = true
            completion?(false)
            return
        }

        isSyncingVault = true
        let sync = Task.detached { [vault, cloudKitRelay] in
            try VaultCloudKitSyncEngine.synchronize(vault: vault, transport: cloudKitRelay)
        }
        Task { @MainActor in
            let succeeded = (try? await sync.value) != nil
            isSyncingVault = false
            if pendingVaultSyncAfterCurrent {
                pendingVaultSyncAfterCurrent = false
                syncVaultWithCloudKit()
            }
            completion?(succeeded)
        }
    }

    func handleRemotePushNotification(isDismissal: Bool) async -> Bool {
        let syncCloudKit = cloudKitEnabled
        let transport: any CloudKitApprovalRelayTransport = syncCloudKit ? cloudKitRelay : inMemoryRelay
        let decoded: [WatchPendingApproval]? = await Task.detached {
            do {
                let payloads = try transport.fetchPendingApprovalRequests(since: nil)
                let dec = JSONDecoder()
                dec.dateDecodingStrategy = .iso8601
                let now = Date()
                return payloads.compactMap { raw in
                    guard let env = try? dec.decode(RelayEnvelopePayload.self, from: raw),
                          env.request.expiresAt > now
                    else { return nil }
                    return WatchPendingApproval(id: env.request.id, request: env.request, challengeNonce: env.challengeNonce)
                }
            } catch {
                return nil
            }
        }.value

        guard let decoded else { return false }
        pendingApprovals = decoded
        if isDismissal || decoded.isEmpty {
            UNUserNotificationCenter.current().removeAllDeliveredNotifications()
        }
        return true
    }

    private func activateWatchConnectivity() {
        #if canImport(WatchConnectivity)
        if WCSession.isSupported() {
            let session = WCSession.default
            session.delegate = self
            session.activate()
            companionReachable = session.isReachable
        }
        #endif
    }

    private func sendWatchIdentityToCompanion(force: Bool = false) {
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported(), force || !hasSentWatchIdentityToCompanionThisSession else { return }
        let session = WCSession.default
        guard session.activationState == .activated else { return }
        guard let pubKey = try? deviceKeyProvider.publicKeyX963() else { return }
        let payload: [String: Any] = [
            "type": "watch_register_device",
            "deviceID": deviceID.uuidString,
            "deviceName": "Apple Watch",
            "publicKeyB64": pubKey.base64EncodedString(),
        ]
        session.transferUserInfo(payload)
        hasSentWatchIdentityToCompanionThisSession = true
        #endif
    }

    func requestCompanionSync() {
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported() else { return }
        let session = WCSession.default
        guard session.activationState == .activated, session.isReachable else { return }
        session.sendMessage(["type": "watch_request_sync"], replyHandler: nil, errorHandler: nil)
        #endif
    }

    private func notifyCompanionDecision(requestID: UUID, responseData: Data, needsRelay: Bool) {
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported() else { return }
        let session = WCSession.default
        guard session.activationState == .activated else { return }
        let payload: [String: Any] = [
            "type": "watch_approval_response",
            "requestID": requestID.uuidString,
            "responseData": responseData,
            "needsRelay": needsRelay,
        ]
        if session.isReachable {
            session.sendMessage(payload, replyHandler: nil, errorHandler: nil)
        }
        session.transferUserInfo(payload)
        #endif
    }

    private func applyCompanionContext(
        rawEnvelopes: [Data]?,
        cloudKitOverride: Bool?,
        vaultSyncTimestamp: TimeInterval?
    ) {
        let wasCloudKitEnabled = cloudKitEnabled
        if let cloudKitOverride, cloudKitOverride != wasCloudKitEnabled {
            cloudKitEnabled = cloudKitOverride
        }
        if let vaultSyncTimestamp, cloudKitEnabled, vaultSyncTimestamp > lastCompanionVaultSyncTimestamp {
            lastCompanionVaultSyncTimestamp = vaultSyncTimestamp
            if wasCloudKitEnabled {
                syncVaultWithCloudKit()
            }
        }
        guard let rawEnvelopes else { return }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let decoded: [WatchPendingApproval] = rawEnvelopes.compactMap { raw in
            guard let env = try? dec.decode(RelayEnvelopePayload.self, from: raw) else { return nil }
            return WatchPendingApproval(id: env.request.id, request: env.request, challengeNonce: env.challengeNonce)
        }
        pendingApprovals = decoded
        statusMessage = "iPhone 동기화 완료 (대기 \(decoded.count)건)"
    }

    func canApproveOnWatch(_ request: ApprovalRequest) -> Bool {
        if request.requiresHighAssuranceApproval {
            return allowWatchHighRiskApprovals
        }
        return true
    }

    private struct RelayEnvelopePayload: Codable {
        let request: ApprovalRequest
        let challengeNonce: Data
    }

    func refreshPendingApprovals(manual: Bool = false) {
        if manual {
            sendWatchIdentityToCompanion(force: true)
        }
        requestCompanionSync()
        let syncCloudKit = cloudKitEnabled
        let shouldPublishDevice = syncCloudKit && (manual || !hasPublishedTrustedDeviceThisSession)
        if shouldPublishDevice {
            hasPublishedTrustedDeviceThisSession = true
        }
        let transport: any CloudKitApprovalRelayTransport = syncCloudKit ? cloudKitRelay : inMemoryRelay
        let id = deviceID
        let provider = deviceKeyProvider
        Task.detached {
            do {
                if shouldPublishDevice, let pubKey = try? provider.publicKeyX963() {
                    let descriptor = DeviceKeyDescriptor(
                        deviceID: id,
                        deviceName: "Apple Watch",
                        publicKeyX963: pubKey
                    )
                    try? transport.publishTrustedDevice(descriptor)
                }
                let payloads = try transport.fetchPendingApprovalRequests(since: nil)
                let dec = JSONDecoder()
                dec.dateDecodingStrategy = .iso8601
                let decoded: [WatchPendingApproval] = payloads.compactMap { raw in
                    guard let env = try? dec.decode(RelayEnvelopePayload.self, from: raw) else { return nil }
                    return WatchPendingApproval(id: env.request.id, request: env.request, challengeNonce: env.challengeNonce)
                }
                await MainActor.run {
                    self.pendingApprovals = decoded
                    self.statusMessage = "CloudKit 확인 완료 (대기 \(decoded.count)건 · 기기 등록됨)"
                }
            } catch {
                await MainActor.run {
                    self.statusMessage = "CloudKit 오류: \(error.localizedDescription)"
                }
            }
        }
    }

    func respond(_ item: WatchPendingApproval, approve: Bool) {
        if approve && !canApproveOnWatch(item.request) {
            statusMessage = "고위험 요청(.strict / --once / Sealed Drop / 셸)은 Watch에서 기본 차단됩니다."
            return
        }

        let transport: any CloudKitApprovalRelayTransport = cloudKitEnabled ? cloudKitRelay : inMemoryRelay
        let id = deviceID
        let provider = deviceKeyProvider
        let vaultStore = vault

        Task.detached {
            do {
                var dekBoxes: [HPKEDEKBox]? = nil
                if approve, let macPub = item.request.macEphemeralPublicKey, !item.request.wrappedDEKs.isEmpty {
                    let digest = CanonicalRequestDigest.compute(for: item.request, challengeNonce: item.challengeNonce)
                    var sealedList: [HPKEDEKBox] = []
                    for desc in item.request.wrappedDEKs {
                        if var rawDEK = try? vaultStore.unwrapDEK(for: desc.recordID, descriptor: desc) {
                            defer { MemoryZeroizer.zeroize(&rawDEK) }
                            let box = try HPKEDEKCrypto.sealDEK(
                                dekData: rawDEK,
                                recordID: desc.recordID,
                                masterKeyID: desc.masterKeyID,
                                macEphemeralPublicKey: macPub,
                                requestDigest: digest,
                                responderDeviceID: id
                            )
                            sealedList.append(box)
                        }
                    }
                    if !sealedList.isEmpty { dekBoxes = sealedList }
                }

                let response = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
                    for: item.request,
                    deviceID: id,
                    deviceClass: .watch,
                    action: approve ? .approve : .deny,
                    challengeNonce: item.challengeNonce,
                    unwrappedDEKs: dekBoxes,
                    using: provider
                )
                let enc = JSONEncoder()
                enc.dateEncodingStrategy = .iso8601
                let responseData = try enc.encode(response)
                do {
                    _ = try transport.commitApprovalResponseCAS(
                        requestID: item.request.id,
                        responseData: responseData,
                        expectedChangeTag: nil
                    )
                    await MainActor.run {
                        self.pendingApprovals.removeAll { $0.id == item.id }
                        self.notifyCompanionDecision(requestID: item.request.id, responseData: responseData, needsRelay: false)
                        self.statusMessage = approve ? "Watch 승인 완료 (P-256 서명)" : "Watch 거절 전송 완료"
                    }
                } catch CloudKitTransportError.serverRecordChanged {
                    await MainActor.run {
                        self.pendingApprovals.removeAll { $0.id == item.id }
                        self.statusMessage = "다른 기기가 먼저 처리하여 자동 해제됨"
                    }
                } catch {
                    await MainActor.run {
                        self.pendingApprovals.removeAll { $0.id == item.id }
                        self.notifyCompanionDecision(requestID: item.request.id, responseData: responseData, needsRelay: true)
                        self.statusMessage = "iPhone 릴레이로 Watch 응답 전송됨"
                    }
                }
            } catch {
                await MainActor.run {
                    self.statusMessage = "오류: \(error.localizedDescription)"
                }
            }
        }
    }
}

#if canImport(WatchConnectivity)
extension KCSecretWatchModel: WCSessionDelegate {
    nonisolated func session(
        _ session: WCSession,
        activationDidCompleteWith activationState: WCSessionActivationState,
        error: Error?
    ) {
        let reachable = session.isReachable
        let context = session.receivedApplicationContext
        let rawEnvelopes = context["pending_envelopes"] as? [Data]
        let cloudKitOverride = context["cloudkit_enabled"] as? Bool
        let vaultSyncTimestamp = context["vaultSyncTimestamp"] as? TimeInterval
        Task { @MainActor in
            self.companionReachable = reachable
            self.applyCompanionContext(
                rawEnvelopes: rawEnvelopes,
                cloudKitOverride: cloudKitOverride,
                vaultSyncTimestamp: vaultSyncTimestamp
            )
            self.sendWatchIdentityToCompanion()
            if reachable {
                self.requestCompanionSync()
            }
        }
    }

    nonisolated func sessionReachabilityDidChange(_ session: WCSession) {
        let reachable = session.isReachable
        Task { @MainActor in
            self.companionReachable = reachable
            if reachable {
                self.sendWatchIdentityToCompanion()
                self.requestCompanionSync()
            }
        }
    }

    nonisolated func session(_ session: WCSession, didReceiveApplicationContext applicationContext: [String: Any]) {
        receiveCompanionContext(applicationContext)
    }

    nonisolated func session(_ session: WCSession, didReceiveMessage message: [String: Any]) {
        receiveCompanionContext(message)
    }

    private nonisolated func receiveCompanionContext(_ context: [String: Any]) {
        let rawEnvelopes = context["pending_envelopes"] as? [Data]
        let cloudKitOverride = context["cloudkit_enabled"] as? Bool
        let vaultSyncTimestamp = context["vaultSyncTimestamp"] as? TimeInterval
        Task { @MainActor in
            self.applyCompanionContext(
                rawEnvelopes: rawEnvelopes,
                cloudKitOverride: cloudKitOverride,
                vaultSyncTimestamp: vaultSyncTimestamp
            )
        }
    }
}
#endif

#if canImport(WatchKit)
final class KCSecretWatchDelegate: NSObject, WKApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching() {
        UNUserNotificationCenter.current().delegate = self
        WKApplication.shared().registerForRemoteNotifications()
    }

    func didReceiveRemoteNotification(_ userInfo: [AnyHashable: Any]) async -> WKBackgroundFetchResult {
        if CloudKitNotificationRouter.classify(userInfo: userInfo) == .vaultChanged {
            guard let model = KCSecretWatchModel.shared else { return .noData }
            return await withCheckedContinuation { continuation in
                model.syncVaultWithCloudKit { succeeded in
                    continuation.resume(returning: succeeded ? .newData : .failed)
                }
            }
        }
        let ckNotification = CKNotification(fromRemoteNotificationDictionary: userInfo)
        let isDismissal = ckNotification?.subscriptionID == "kc-secret-approval-dismiss-silent-v4"
        if let model = KCSecretWatchModel.shared {
            let ok = await model.handleRemotePushNotification(isDismissal: isDismissal)
            return ok ? .newData : .failed
        }
        if isDismissal {
            UNUserNotificationCenter.current().removeAllDeliveredNotifications()
        }
        return .noData
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor in
            KCSecretWatchModel.shared?.refreshPendingApprovals()
        }
        completionHandler([.banner, .sound, .list])
    }
}
#endif

@main
struct KCSecretWatchApp: App {
    #if canImport(WatchKit)
    @WKApplicationDelegateAdaptor(KCSecretWatchDelegate.self) private var watchDelegate
    #endif
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model = KCSecretWatchModel()

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                List {
                    if let msg = model.statusMessage {
                        Text(msg)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    Section("승인 대기") {
                        if model.pendingApprovals.isEmpty {
                            Text("대기 중인 요청이 없습니다.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(model.pendingApprovals) { item in
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(item.request.keys.joined(separator: ", "))
                                        .font(.headline)
                                    Text(item.request.commandSummary ?? item.request.action ?? "요청")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    if !model.canApproveOnWatch(item.request) {
                                        Text("고위험 요청은 Watch에서 기본 차단됩니다.")
                                            .font(.caption2)
                                            .foregroundStyle(.red)
                                    }
                                    HStack {
                                        Button("거절", role: .destructive) {
                                            model.respond(item, approve: false)
                                        }
                                        Button("승인") {
                                            model.respond(item, approve: true)
                                        }
                                        .disabled(!model.canApproveOnWatch(item.request))
                                    }
                                }
                            }
                        }
                    }

                    Section("연동 및 정책") {
                        Label(
                            model.companionReachable ? "iPhone 연결됨" : "독립 모드 (CloudKit)",
                            systemImage: model.companionReachable ? "iphone.and.arrow.forward" : "icloud"
                        )
                        .font(.caption2)
                        .foregroundStyle(model.companionReachable ? .green : .secondary)
                        Toggle("CloudKit 직접 수신", isOn: $model.cloudKitEnabled)
                        Toggle("고위험(.strict/1회/셸) 허용", isOn: $model.allowWatchHighRiskApprovals)
                        Button("요청 및 기기 동기화") {
                            model.refreshPendingApprovals(manual: true)
                        }
                        Text("버전 v\(model.appVersionDisplay)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                .navigationTitle("kc-secret")
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        model.syncVaultWithCloudKit()
                    }
                }
                .task {
                    while !Task.isCancelled {
                        model.refreshPendingApprovals()
                        try? await Task.sleep(for: .seconds(4))
                    }
                }
            }
        }
    }
}

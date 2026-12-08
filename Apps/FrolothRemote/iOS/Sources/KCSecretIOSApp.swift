import CloudKit
import CryptoKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import LocalAuthentication
import Observation
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import UserNotifications
import WatchConnectivity

enum IOSAppTab: Int, Hashable {
    case vault
    case approvals
    case pairing
    case remoteControl
}

private enum IOSPresenceError: LocalizedError {
    case unavailable
    case unsuccessful

    var errorDescription: String? {
        switch self {
        case .unavailable: "Face ID 또는 기기 암호를 사용할 수 없습니다."
        case .unsuccessful: "본인 인증을 완료하지 못했습니다."
        }
    }
}

private final class SingleUseAuthContextBox: @unchecked Sendable {
    private let lock = NSLock()
    private var context: LAContext?

    func store(_ context: LAContext) {
        let previous = lock.withLock {
            let old = self.context
            self.context = context
            return old
        }
        previous?.invalidate()
    }

    func consume() -> LAContext? {
        lock.withLock {
            defer { context = nil }
            return context
        }
    }

    func invalidate() {
        consume()?.invalidate()
    }
}

private struct AuthBoundSecureEnclaveSigner: DeviceSigningKeyProvider {
    let base: SecureEnclaveDeviceKeyProvider
    let authBox: SingleUseAuthContextBox

    var usesSecureEnclave: Bool { base.usesSecureEnclave }
    func publicKeyX963() throws -> Data { try base.publicKeyX963() }

    func sign(_ payload: Data) throws -> Data {
        let context = authBox.consume()
        defer { context?.invalidate() }
        return try base.sign(payload, authenticationContext: context)
    }
}

private struct IOSUserPresenceAuthenticator: UserPresenceAuthenticator {
    let authBox: SingleUseAuthContextBox?

    func authenticate(reason: String) async throws -> ApprovalAuthMethod {
        do {
            let context = try await evaluate(.deviceOwnerAuthenticationWithBiometrics, reason: reason)
            if let authBox {
                authBox.store(context)
            } else {
                context.invalidate()
            }
            return .localBiometrics
        } catch let error as LAError where [
            .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .userFallback
        ].contains(error.code) {
            try Task.checkCancellation()
            let context = try await evaluate(.deviceOwnerAuthentication, reason: reason)
            if let authBox {
                authBox.store(context)
            } else {
                context.invalidate()
            }
            return .localPasscode
        }
    }

    private func evaluate(_ policy: LAPolicy, reason: String) async throws -> LAContext {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            context.invalidate()
            if let error { throw error }
            throw IOSPresenceError.unavailable
        }
        do {
            guard try await context.evaluatePolicy(policy, localizedReason: reason) else {
                context.invalidate()
                throw IOSPresenceError.unsuccessful
            }
            return context
        } catch {
            context.invalidate()
            throw error
        }
    }
}

@MainActor
private final class IOSSecretClipboard: SecretClipboard {
    private var copiedChangeCount: Int?

    // VaultSession calls the synchronous port on the main actor.
    nonisolated func copy(_ secret: String, clearAfterSeconds: Int) {
        MainActor.assumeIsolated {
            let pasteboard = UIPasteboard.general
            pasteboard.setItems(
                [[UTType.utf8PlainText.identifier: secret]],
                options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(TimeInterval(clearAfterSeconds))]
            )
            copiedChangeCount = pasteboard.changeCount
        }
    }

    nonisolated func clear() {
        MainActor.assumeIsolated {
            let pasteboard = UIPasteboard.general
            if pasteboard.changeCount == copiedChangeCount { pasteboard.items = [] }
            copiedChangeCount = nil
        }
    }
}

private struct UserDefaultsDeviceSettingsStore: DeviceSettingsStore, @unchecked Sendable {
    private static let settingsKey = "kc_secret.ios.device_settings"
    private static let legacySyncKey = "kc_secret.ios.cloudkit_enabled"
    let defaults: UserDefaults
    let sharedStore: SharedDeviceIdentityStore

    func load() -> DeviceSettings {
        let settings: DeviceSettings
        if let data = defaults.data(forKey: Self.settingsKey),
           let decoded = try? JSONDecoder().decode(DeviceSettings.self, from: data) {
            settings = decoded
        } else {
            settings = DeviceSettings(cloudKitSyncEnabled: defaults.object(forKey: Self.legacySyncKey) as? Bool ?? true)
        }
        _ = sharedStore.saveDeviceSettings(settings)
        return settings
    }

    func save(_ settings: DeviceSettings) {
        if let data = try? JSONEncoder().encode(settings) {
            defaults.set(data, forKey: Self.settingsKey)
        }
        defaults.set(settings.cloudKitSyncEnabled, forKey: Self.legacySyncKey)
        _ = sharedStore.saveDeviceSettings(settings)
    }
}

private final class IOSCompanionLink: NSObject, CompanionLink, WCSessionDelegate, @unchecked Sendable {
    let incoming: AsyncStream<CompanionMessage>
    private let continuation: AsyncStream<CompanionMessage>.Continuation

    override init() {
        let stream = AsyncStream<CompanionMessage>.makeStream()
        incoming = stream.stream
        continuation = stream.continuation
        super.init()
    }

    @MainActor func activate() {
        guard WCSession.isSupported() else { return }
        let session = WCSession.default
        session.delegate = self
        session.activate()
        updateState(session)
    }

    func send(_ message: CompanionMessage) -> Bool {
        guard WCSession.isSupported() else { return false }
        let session = WCSession.default
        guard session.activationState == .activated, session.isPaired, session.isWatchAppInstalled else { return false }
        let payload = message.toDictionary()
        switch message {
        case .syncState:
            do {
                try session.updateApplicationContext(payload)
                return true
            } catch {
                return false
            }
        default:
            session.transferUserInfo(payload)
            return true
        }
    }

    func session(
        _ session: WCSession,
        activationDidCompleteWith activationState: WCSessionActivationState,
        error: Error?
    ) {
        updateState(session)
    }

    func sessionDidBecomeInactive(_ session: WCSession) {}
    func sessionDidDeactivate(_ session: WCSession) { session.activate() }
    func sessionWatchStateDidChange(_ session: WCSession) { updateState(session) }
    func sessionReachabilityDidChange(_ session: WCSession) { updateState(session) }
    func session(_ session: WCSession, didReceiveMessage message: [String: Any]) { receive(message) }
    func session(_ session: WCSession, didReceiveUserInfo userInfo: [String: Any]) { receive(userInfo) }

    private func receive(_ payload: [String: Any]) {
        if let message = CompanionMessage.fromDictionary(payload) { continuation.yield(message) }
    }

    private func updateState(_ session: WCSession) {
        let paired = session.isPaired
        let installed = session.isWatchAppInstalled
        let reachable = session.isReachable
        let activated = session.activationState == .activated
        Task { @MainActor in
            KCSecretIOSAppModel.shared?.updateWatchState(
                paired: paired, installed: installed, reachable: reachable, activated: activated
            )
        }
    }
}

@MainActor @Observable
final class KCSecretIOSAppModel {
    static weak var shared: KCSecretIOSAppModel?

    private enum DefaultsKey {
        static let deviceID = "kc_secret.ios.device_id"
        static let pairedMacName = "kc_secret.ios.paired_mac_name"
        static let pairedHostDNS = "kc_secret.ios.paired_host_dns"
        static let pairedAt = "kc_secret.ios.paired_at"
    }

    let core: AppCore
    let deviceID: UUID
    let deviceName: String
    let approvalDeviceClass: AppleDeviceClass
    let watchSupported = WCSession.isSupported()
    var selectedTab: IOSAppTab = .vault
    private(set) var unlockError: String?
    var pairingLinkInput = ""
    private(set) var pairingSASCode: String?
    private(set) var parsedInvite: PairingInvitePayload?
    var pairingErrorMessage: String?
    private(set) var isConfirmingPairing = false
    private(set) var pairedMacName: String?
    private(set) var pairedHostDNS: String?
    private(set) var pairedAt: Date?
    private(set) var watchPaired = false
    private(set) var watchAppInstalled = false
    private(set) var watchReachable = false
    private(set) var pushAuthorizationStatus = "확인 중"
    var apnsRegistrationStatus = "등록 대기 중"
    private(set) var pendingApprovalPromptFromPush = false

    private let authBox: SingleUseAuthContextBox
    private let authenticator: IOSUserPresenceAuthenticator
    private let deviceKeyProvider: SecureEnclaveDeviceKeyProvider
    private let cloudKitRelay: CloudKitPrivateDatabaseTransport
    private let companion: IOSCompanionLink
    private let companionListener: Task<Void, Never>
    private let defaults: UserDefaults
    private var isRegisteringSubscriptions = false
    private var hasRegisteredSubscriptions = false

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let group = KeychainMasterKeyringStore.resolveAccessGroup()
        let keyring = KeychainMasterKeyringStore(accessGroup: group, allowLocalOSSFallback: true)
        let sharedStore = SharedDeviceIdentityStore(accessGroup: group)
        #if targetEnvironment(simulator)
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: true)
        #else
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: false)
        #endif
        let storedID = defaults.string(forKey: DefaultsKey.deviceID).flatMap { UUID(uuidString: $0) }
            ?? sharedStore.loadDeviceID()
        let id = storedID ?? UUID()
        defaults.set(id.uuidString, forKey: DefaultsKey.deviceID)
        _ = sharedStore.saveDeviceID(id)

        let name = UIDevice.current.name
        let deviceClass: AppleDeviceClass = UIDevice.current.userInterfaceIdiom == .pad ? .iPad : .iPhone
        let authBox = SingleUseAuthContextBox()
        let authenticator = IOSUserPresenceAuthenticator(authBox: nil)
        let approvalAuthenticator = IOSUserPresenceAuthenticator(authBox: authBox)
        let signer = AuthBoundSecureEnclaveSigner(base: baseSigner, authBox: authBox)
        let relay = CloudKitPrivateDatabaseTransport()
        let companion = IOSCompanionLink()
        self.deviceID = id
        self.deviceName = name
        self.approvalDeviceClass = deviceClass
        self.authBox = authBox
        self.deviceKeyProvider = baseSigner
        self.authenticator = authenticator
        self.cloudKitRelay = relay
        self.companion = companion
        let core = AppCore(
            vault: EncryptedVaultStore(keyringStore: keyring),
            identity: DeviceIdentity(id: id, name: name, deviceClass: deviceClass, signer: signer),
            authenticator: authenticator,
            approvalAuthenticator: approvalAuthenticator,
            clipboard: IOSSecretClipboard(),
            settingsStore: UserDefaultsDeviceSettingsStore(defaults: defaults, sharedStore: sharedStore),
            transportSelector: RelayTransportSelector(cloudKitTransport: relay),
            companion: companion
        )
        self.core = core
        companionListener = Task { await core.listenToCompanion() }

        if let savedMac = defaults.string(forKey: DefaultsKey.pairedMacName), !savedMac.isEmpty {
            pairedMacName = savedMac
            pairedHostDNS = defaults.string(forKey: DefaultsKey.pairedHostDNS)
            pairedAt = defaults.object(forKey: DefaultsKey.pairedAt) as? Date
        }
        apnsRegistrationStatus = KCSecretIOSAppDelegate.cachedAPNSStatus ?? apnsRegistrationStatus
        Self.shared = self
        companion.activate()
    }

    deinit { companionListener.cancel() }

    var cloudKitSyncEnabled: Bool {
        get { core.settings.cloudKitSyncEnabled }
        set {
            guard cloudKitSyncEnabled != newValue else { return }
            core.settings.cloudKitSyncEnabled = newValue
            if newValue {
                registerSilentSubscriptionsIfNeeded()
                Task { _ = await sync(.foreground) }
                Task { _ = await refreshApprovals() }
            } else {
                core.proxyAuth.cancel()
                core.inbox.receive([])
                core.status.dismiss()
            }
            sendWatchSnapshot()
        }
    }

    var publicKeyFingerprint: String {
        guard let key = try? deviceKeyProvider.publicKeyX963() else { return "확인할 수 없음" }
        return SHA256.hash(data: key).prefix(8).map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        if let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    func start() async {
        configurePushNotifications(promptUser: true, reregisterSubscriptions: false)
        let openedFromPush = KCSecretIOSAppDelegate.consumePendingOpenApprovalsFromPush()
        if openedFromPush { openApprovalsFromNotification() }
        async let initialSync: UIBackgroundFetchResult = sync(.launch)
        if openedFromPush {
            _ = await initialSync
        } else {
            async let initialRefresh: UIBackgroundFetchResult = refreshApprovals()
            _ = await (initialSync, initialRefresh)
        }
    }

    func unlock() async {
        guard core.vault.lockState == .locked else { return }
        unlockError = nil
        do {
            try await core.vault.unlock(reason: "kc-secret 보관함 잠금 해제")
            if core.vault.isUnlocked { pendingApprovalPromptFromPush = false }
        } catch is CancellationError {
            return
        } catch {
            unlockError = error.localizedDescription
        }
    }

    func lock() {
        core.vault.lock()
        core.status.dismiss()
        unlockError = nil
    }

    @discardableResult
    func sync(_ trigger: SyncTrigger) async -> UIBackgroundFetchResult {
        guard cloudKitSyncEnabled else { return .noData }
        registerSilentSubscriptionsIfNeeded()
        do {
            let outcome = try await core.sync.request(trigger)
            guard !outcome.skippedBecauseDisabled else { return .noData }
            return outcome.receivedCount > 0 ? .newData : .noData
        } catch {
            return .failed
        }
    }

    @discardableResult
    func refreshApprovals(
        manual: Bool = false,
        retryIfEmpty: Bool = false,
        fromPush: Bool = false
    ) async -> UIBackgroundFetchResult {
        guard cloudKitSyncEnabled else { return .noData }
        let previous = core.inbox.items.map(\.id)
        do {
            try await core.inbox.refresh(forceTrailing: manual || fromPush)
            if retryIfEmpty, core.inbox.items.isEmpty {
                try await Task.sleep(for: .milliseconds(1200))
                try await core.inbox.refresh(forceTrailing: true)
            }
            guard cloudKitSyncEnabled else { return .noData }
            sendWatchSnapshot()
            let items = core.inbox.items
            if fromPush, items.isEmpty {
                core.status.post(.info, "도착한 승인 요청이 이미 처리되었거나 만료되었습니다.")
            } else if manual {
                core.status.post(
                    .info,
                    items.isEmpty ? "확인 완료 · 대기 중인 승인 요청이 없습니다." : "대기 요청 \(items.count)건을 확인했습니다."
                )
            }
            return items.map(\.id) == previous ? .noData : .newData
        } catch is CancellationError {
            return .noData
        } catch {
            if manual || fromPush {
                core.status.post(.error, "승인 요청을 불러오지 못했습니다. \(error.localizedDescription)")
            }
            return .failed
        }
    }

    func respond(to item: InboxItem, action: RemoteApprovalAction, secret: String?) async -> Bool {
        guard core.vault.isUnlocked, let current = core.inbox.items.first(where: { $0.id == item.id }),
              current.envelope.request == item.envelope.request,
              current.envelope.challengeNonce == item.envelope.challengeNonce else { return false }
        defer { authBox.invalidate() }
        await core.inbox.respond(id: item.id, action: action, secret: secret)
        sendWatchSnapshot()
        return !core.inbox.items.contains { $0.id == item.id }
    }

    func requestProxyAuthFromOtherDevice(reason: String) async {
        guard cloudKitSyncEnabled else { return }
        if case .waiting = core.proxyAuth.state { return }
        await core.proxyAuth.request(domain: deviceName, reason: reason, callerProcess: deviceName, timeoutSeconds: 90)
    }

    func copyPublicKey() {
        do {
            let key = try deviceKeyProvider.publicKeyX963().base64EncodedString()
            UIPasteboard.general.string = "\(deviceID.uuidString):\(key)"
            core.status.post(.info, "기기 ID와 P-256 공개 키를 복사했습니다.")
        } catch {
            pairingErrorMessage = "기기 공개 키를 읽지 못했습니다. \(error.localizedDescription)"
        }
    }

    func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == PairingInviteCodec.scheme else { return }
        selectedTab = .pairing
        applyPairingLink(url.absoluteString)
    }

    func applyPairingLink(_ rawLink: String) {
        pairingLinkInput = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        pairingErrorMessage = nil
        parsedInvite = nil
        pairingSASCode = nil
        do {
            let invite = try PairingInviteCodec.decode(pairingLinkInput)
            let sas = try invite.computeBilateralSAS(iosPublicKey: deviceKeyProvider.publicKeyX963())
            parsedInvite = invite
            pairingSASCode = PairingInviteCodec.formatSAS(sas)
        } catch let error as PairingInviteParseError {
            pairingErrorMessage = error.userMessage
        } catch {
            pairingErrorMessage = "초대 링크를 처리하지 못했습니다. \(error.localizedDescription)"
        }
    }

    func pastePairingLinkFromClipboard() {
        guard let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty else {
            pairingErrorMessage = "Mac에서 초대 링크를 복사한 뒤 다시 시도하세요."
            return
        }
        applyPairingLink(text)
    }

    func confirmPairing() async {
        guard !isConfirmingPairing, let invite = parsedInvite else { return }
        isConfirmingPairing = true
        pairingErrorMessage = nil
        defer { isConfirmingPairing = false }
        do {
            guard !invite.isExpired() else { throw PairingInviteParseError.expired(expiredAt: invite.expiresAt) }
            let lockGeneration = core.vault.lockGeneration
            _ = try await authenticator.authenticate(reason: "\(invite.hostDisplayName) 연결 확인")
            try Task.checkCancellation()
            guard parsedInvite == invite, core.vault.isUnlocked, core.vault.lockGeneration == lockGeneration else { return }
            guard !invite.isExpired() else { throw PairingInviteParseError.expired(expiredAt: invite.expiresAt) }

            // The legacy invite carries an ephemeral X25519 key, not a CloudKit signing descriptor.
            let now = Date()
            pairedMacName = invite.hostDisplayName
            pairedHostDNS = invite.hostDNSName
            pairedAt = now
            defaults.set(invite.hostDisplayName, forKey: DefaultsKey.pairedMacName)
            defaults.set(invite.hostDNSName, forKey: DefaultsKey.pairedHostDNS)
            defaults.set(now, forKey: DefaultsKey.pairedAt)
            clearPairingDraft()
            core.status.post(.success, "\(invite.hostDisplayName)의 수동 연결 정보를 저장했습니다.")
        } catch let error as PairingInviteParseError {
            clearPairingDraft()
            pairingErrorMessage = error.userMessage
        } catch is CancellationError {
            return
        } catch {
            guard parsedInvite == invite else { return }
            pairingErrorMessage = "연결 확인을 완료하지 못했습니다. \(error.localizedDescription)"
        }
    }

    func disconnectPairedMac() {
        pairedMacName = nil
        pairedHostDNS = nil
        pairedAt = nil
        defaults.removeObject(forKey: DefaultsKey.pairedMacName)
        defaults.removeObject(forKey: DefaultsKey.pairedHostDNS)
        defaults.removeObject(forKey: DefaultsKey.pairedAt)
        clearPairingDraft()
        core.status.post(.info, "수동 연결 정보를 삭제했습니다.")
    }

    func clearPairingDraft() {
        pairingLinkInput = ""
        parsedInvite = nil
        pairingSASCode = nil
        pairingErrorMessage = nil
    }

    fileprivate func updateWatchState(paired: Bool, installed: Bool, reachable: Bool, activated: Bool) {
        watchPaired = paired
        watchAppInstalled = installed
        watchReachable = reachable
        if activated && installed { sendWatchSnapshot() }
    }

    @discardableResult
    func sendWatchSnapshot() -> Bool {
        let envelopes = cloudKitSyncEnabled ? core.inbox.items.compactMap { try? ApprovalRelayCodec.encode($0.envelope) } : []
        return companion.send(.syncState(
            pendingEnvelopes: envelopes, cloudKitEnabled: cloudKitSyncEnabled,
            vaultSyncTimestamp: core.sync.lastCompletedAt?.timeIntervalSince1970
        ))
    }

    private func registerSilentSubscriptionsIfNeeded(force: Bool = false) {
        guard cloudKitSyncEnabled, !isRegisteringSubscriptions, force || !hasRegisteredSubscriptions else { return }
        isRegisteringSubscriptions = true
        Task {
            defer { isRegisteringSubscriptions = false }
            do {
                try await Task.detached { [cloudKitRelay] in try cloudKitRelay.registerSilentSubscriptions() }.value
                hasRegisteredSubscriptions = true
            } catch {
                if force { core.status.post(.error, "CloudKit 알림 구독을 등록하지 못했습니다. \(error.localizedDescription)") }
            }
        }
    }

    func configurePushNotifications(promptUser: Bool, reregisterSubscriptions: Bool = true) {
        KCSecretIOSAppDelegate.registerApprovalNotificationCategories()
        Task {
            let center = UNUserNotificationCenter.current()
            if promptUser { _ = try? await center.requestAuthorization(options: [.alert, .sound, .badge]) }
            switch await center.notificationSettings().authorizationStatus {
            case .authorized, .provisional, .ephemeral: pushAuthorizationStatus = "허용됨"
            case .denied: pushAuthorizationStatus = "거부됨"
            case .notDetermined: pushAuthorizationStatus = "권한 요청 전"
            @unknown default: pushAuthorizationStatus = "알 수 없음"
            }
            UIApplication.shared.registerForRemoteNotifications()
            registerSilentSubscriptionsIfNeeded(force: reregisterSubscriptions)
        }
    }

    func openApprovalsFromNotification() {
        pendingApprovalPromptFromPush = !core.vault.isUnlocked
        selectedTab = .approvals
        Task { _ = await refreshApprovals(retryIfEmpty: true, fromPush: true) }
        Task { await unlock() }
    }
}

final class KCSecretIOSAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    @MainActor private static var pendingOpenApprovalsFromPush = false
    @MainActor static var cachedAPNSStatus: String?

    @MainActor static func consumePendingOpenApprovalsFromPush() -> Bool {
        defer { pendingOpenApprovalsFromPush = false }
        return pendingOpenApprovalsFromPush
    }

    static func registerApprovalNotificationCategories() {
        // KCSecretNCE renders policy-aware interactive controls (Face ID approve / session / deny / open app)
        // directly inside the long-press notification sheet so actions never duplicate or fire in background.
        let category = UNNotificationCategory(
            identifier: PushApprovalNotification.categoryID,
            actions: [],
            intentIdentifiers: [],
            options: [.hiddenPreviewsShowTitle]
        )
        UNUserNotificationCenter.current().setNotificationCategories([category])
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        Self.registerApprovalNotificationCategories()
        application.registerForRemoteNotifications()
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        let status = "APNs 등록됨"
        Self.cachedAPNSStatus = status
        KCSecretIOSAppModel.shared?.apnsRegistrationStatus = status
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        let status = "APNs 등록 오류. \(error.localizedDescription)"
        Self.cachedAPNSStatus = status
        KCSecretIOSAppModel.shared?.apnsRegistrationStatus = status
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any]
    ) async -> UIBackgroundFetchResult {
        let kind = CloudKitNotificationRouter.classify(userInfo: userInfo)
        let isDismissal = kind == .approvalRelayChanged
            && CKNotification(fromRemoteNotificationDictionary: userInfo)?.subscriptionID == "kc-secret-approval-dismiss-silent-v4"
        guard let model = KCSecretIOSAppModel.shared else {
            if isDismissal { UNUserNotificationCenter.current().removeAllDeliveredNotifications() }
            return .noData
        }
        switch kind {
        case .vaultChanged:
            return await model.sync(.push)
        case .approvalRelayChanged:
            let result = await model.refreshApprovals(retryIfEmpty: !isDismissal)
            if isDismissal || (result != .failed && model.core.inbox.items.isEmpty) {
                UNUserNotificationCenter.current().removeAllDeliveredNotifications()
            }
            return result
        case .unknown:
            async let approvals = model.refreshApprovals()
            let results = await (model.sync(.push), approvals)
            if results.0 == .newData || results.1 == .newData { return .newData }
            return results.0 == .failed || results.1 == .failed ? .failed : .noData
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor in _ = await KCSecretIOSAppModel.shared?.refreshApprovals(retryIfEmpty: true) }
        completionHandler([.banner, .sound, .list])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let actionID = PushApprovalActionID(rawValue: response.actionIdentifier)
        nonisolated(unsafe) let finish = completionHandler
        Task { @MainActor in
            defer { finish() }
            if let model = KCSecretIOSAppModel.shared {
                model.openApprovalsFromNotification()
            } else {
                Self.pendingOpenApprovalsFromPush = true
            }
            // Background fallback actions (e.g. Watch mirror or non-NCE tap) cannot present Face ID
            // while backgrounded; post a clear follow-up notice instead of silently dropping the tap.
            if let actionID, actionID != .openApp, UIApplication.shared.applicationState != .active {
                let content = UNMutableNotificationContent()
                content.title = "kc-secret 앱에서 승인 필요"
                content.body = "백그라운드에서 Face ID를 실행할 수 없습니다. 눌러서 앱에서 승인을 완료하세요."
                content.sound = .default
                content.categoryIdentifier = PushApprovalNotification.categoryID
                let req = UNNotificationRequest(
                    identifier: "kc-secret-bg-fallback-\(UUID().uuidString)",
                    content: content,
                    trigger: nil
                )
                try? await UNUserNotificationCenter.current().add(req)
            }
        }
    }
}

@main
struct KCSecretIOSApp: App {
    @UIApplicationDelegateAdaptor(KCSecretIOSAppDelegate.self) private var appDelegate
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = KCSecretIOSAppModel()

    var body: some Scene {
        @Bindable var model = model
        WindowGroup {
            Group {
                if model.core.vault.isUnlocked {
                    TabView(selection: $model.selectedTab) {
                        IOSVaultView(model: model)
                            .tabItem { Label("보관함", systemImage: "key.fill") }
                            .tag(IOSAppTab.vault)

                        ApprovalInboxView(model: model)
                            .tabItem { Label("승인", systemImage: "checkmark.shield.fill") }
                            .badge(model.core.inbox.items.count)
                            .tag(IOSAppTab.approvals)

                        PairingSettingsView(model: model)
                            .tabItem { Label("Mac 연결", systemImage: "icloud") }
                            .tag(IOSAppTab.pairing)

                        RemoteHostListView(vault: model.core.vault)
                            .tabItem { Label("원격 제어", systemImage: "desktopcomputer") }
                            .tag(IOSAppTab.remoteControl)
                    }
                } else {
                    LockScreenView(model: model)
                }
            }
            .task { await model.start() }
            .onOpenURL { model.handleIncomingURL($0) }
            .onChange(of: scenePhase) { _, phase in
                guard phase == .active else { return }
                if model.core.sync.lastCompletedAt.map({ Date().timeIntervalSince($0) >= 3 }) ?? true {
                    Task { await model.sync(.foreground) }
                }
                if KCSecretIOSAppDelegate.consumePendingOpenApprovalsFromPush() {
                    model.openApprovalsFromNotification()
                } else {
                    Task { await model.refreshApprovals() }
                }
            }
        }
    }
}

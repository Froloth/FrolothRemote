import AppKit
import CoreGraphics
import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Security
import SwiftUI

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

enum MacStatusBannerKind: Equatable {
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
        case .info: return .accentColor
        case .success: return .green
        case .error: return .red
        }
    }
}

struct MacStatusBannerMessage: Equatable, Identifiable {
    let id = UUID()
    let kind: MacStatusBannerKind
    let text: String
}

struct MacStatusBannerView: View {
    let banner: MacStatusBannerMessage
    var onDismiss: (() -> Void)? = nil

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: banner.kind.systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(banner.kind.tint)
                .padding(.top, 1)

            Text(banner.text)
                .font(.caption)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 4)

            if let onDismiss {
                Button {
                    onDismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("알림 닫기")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(banner.kind.tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(banner.kind.tint.opacity(0.25), lineWidth: 1)
        )
    }
}

private final class CloudKitRelayFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var _enabled: Bool

    init(_ enabled: Bool) {
        self._enabled = enabled
    }

    var enabled: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _enabled
        }
        set {
            lock.lock()
            _enabled = newValue
            lock.unlock()
        }
    }
}

@MainActor
final class KCSecretMacAppModel: ObservableObject {
    private enum DefaultsKey {
        static let remoteSettings = "io.kc-secret.remote-settings.v3"
        static let localMacDeviceID = "io.kc-secret.mac.device-id.v3"
    }

    @Published var isUnlocked: Bool = false
    @Published var isWaitingForRemoteUnlock: Bool = false
    @Published var isSyncingCloudKit: Bool = false
    @Published var lastSyncedAt: Date?
    @Published var lastCopiedRecordID: UUID?
    @Published var openNewSecretComposerTrigger: Int = 0
    @Published var selectedWindowTab: Int = 0
    @Published var searchText: String = ""
    @Published var records: [SecretRecordMetadata] = []
    @Published private(set) var pendingApprovals: [PendingApprovalItem] = [] {
        didSet {
            let previousIDs = Set(oldValue.map(\.id)).union(remoteIncomingRequests.map(\.request.id))
            updateApprovalPanel(previousRequestIDs: previousIDs)
        }
    }
    @Published private(set) var remoteIncomingRequests: [HybridApprovalDispatchEnvelope] = [] {
        didSet {
            let previousIDs = Set(oldValue.map(\.request.id)).union(pendingApprovals.map(\.id))
            updateApprovalPanel(previousRequestIDs: previousIDs)
        }
    }
    @Published private(set) var remoteRespondingRequestIDs: Set<UUID> = []
    @Published var proxyAuthStatus: String?
    @Published private(set) var isRequestingProxyAuth: Bool = false
    @Published var auditEntries: [AuditEntry] = []
    @Published var passkeys: [PasskeyCredentialDescriptor] = []
    @Published var bridgedItems: [LoginKeychainBridgeEntry] = []
    @Published var pairedDevices: [DeviceKeyDescriptor] = []
    @Published var activeLeaseCount: Int = 0
    @Published var settings: RemoteSecuritySettings
    @Published var swiftailSnapshot: SwiftailNodeSnapshot = SwiftailNodeSnapshot()
    @Published var statusBanner: MacStatusBannerMessage?
    @Published var pairingQRImage: CGImage?
    @Published var pairingLinkPreview: String?
    @Published var activePairingInvite: PairingInvitePayload?
    @Published var pairingSASCode: String?
    @Published var didCopyPairingLink: Bool = false

    let masterKeyring: KeychainMasterKeyringStore
    let vault: EncryptedVaultStore
    let migratingStore: MigratingSecretStore
    let passkeyStore: PasskeyCredentialStore
    let deviceKeyStore: DeviceKeyStore
    let localDeviceKeyProvider: SoftwareDeviceKeyProvider
    let localDeviceID: UUID
    let loginBridgeStore: LoginKeychainBridgeStore
    let cloudKitRelay: CloudKitPrivateDatabaseTransport
    let inMemoryRelay: InMemoryCloudKitTransport
    let hybridOrchestrator: HybridApprovalOrchestrator
    let auditLog: AuditLogStore
    let localAuthenticator: SystemLocalAuthenticator
    let swiftailProvider: SwiftailTransportProvider
    let approvalQueue: ApprovalQueueController
    let daemonService: DaemonService
    let ipcServer: UnixSocketIPCServer
    let clipboardManager: AutoClearingClipboardManager

    /// Most recently created model; lets the app delegate and the daemon callback reach the model.
    static weak var shared: KCSecretMacAppModel?

    private var activePairingPrivateKey: Curve25519.KeyAgreement.PrivateKey?
    private let cloudKitRelayFlag: CloudKitRelayFlag
    private let localHostName = Host.current().localizedName ?? "Mac"
    private var dismissedPanelRequestIDs: Set<UUID> = []
    private let proxyAuthQueue = DispatchQueue(label: "dev.oozoofrog.kcsecret.proxy-auth", qos: .userInitiated)
    private var activeProxyAuthRequestID: UUID?
    private var proxyAuthWork: (item: DispatchWorkItem, completion: DispatchGroup)?
    private nonisolated(unsafe) var lockObservers: [NSObjectProtocol] = []
    private nonisolated(unsafe) var foregroundObserver: NSObjectProtocol?
    private nonisolated(unsafe) var periodicSyncTask: Task<Void, Never>?

    // Auto-sync state (single-flight with trailing coalescing).
    private var pendingSyncAfterCurrent = false
    private var pendingForceUploadAfterCurrent = false
    private var didPublishTrustedDeviceThisSession = false
    private var lastSeenVaultModificationDate: Date?

    private static let foregroundSyncThrottle: TimeInterval = 5
    private static let periodicCheckInterval: UInt64 = 60
    /// Even when `vault.v2.json` is unchanged, pull remote changes at least this often.
    private static let periodicPullInterval: TimeInterval = 300

    init() {
        let loadedSettings: RemoteSecuritySettings
        if let data = UserDefaults.standard.data(forKey: DefaultsKey.remoteSettings),
           let decoded = try? JSONDecoder().decode(RemoteSecuritySettings.self, from: data) {
            loadedSettings = decoded
        } else {
            loadedSettings = RemoteSecuritySettings()
        }
        self.settings = loadedSettings

        let savedDeviceID: UUID
        if let raw = UserDefaults.standard.string(forKey: DefaultsKey.localMacDeviceID),
           let id = UUID(uuidString: raw) {
            savedDeviceID = id
        } else {
            savedDeviceID = UUID()
            UserDefaults.standard.set(savedDeviceID.uuidString, forKey: DefaultsKey.localMacDeviceID)
        }
        self.localDeviceID = savedDeviceID

        let keyring = KeychainMasterKeyringStore(
            accessGroup: KeychainMasterKeyringStore.resolveAccessGroup(),
            allowLocalOSSFallback: true
        )
        let vault = EncryptedVaultStore(keyringStore: keyring)
        let migratingStore = MigratingSecretStore(primary: vault, legacy: KeychainSecretStore())
        let auditLog = AuditLogStore()
        let localAuth = SystemLocalAuthenticator()
        let swiftail = SwiftailTransportProvider()
        let deviceStore = DeviceKeyStore()
        let bridgeStore = LoginKeychainBridgeStore(
            allowlistFileURL: LoginKeychainBridgeStore.defaultAllowlistURL(),
            backend: SystemMacLoginKeychainBackend()
        )
        let ckRelay = CloudKitPrivateDatabaseTransport()
        let memRelay = InMemoryCloudKitTransport()
        let ckFlag = CloudKitRelayFlag(loadedSettings.cloudKitSyncEnabled)
        self.cloudKitRelayFlag = ckFlag
        let orchestrator = HybridApprovalOrchestrator(
            pairedDevices: { deviceStore.list().filter { $0.deviceID != savedDeviceID } },
            cloudKitRelay: ckRelay,
            requesterDeviceID: savedDeviceID,
            pollInterval: 1.5,
            defaultTimeoutSeconds: 95,
            cloudKitRelayProvider: { ckFlag.enabled ? (ckRelay as any CloudKitApprovalRelayTransport) : memRelay }
        )

        let clipboard = AutoClearingClipboardManager(
            autoClearDelaySeconds: 30,
            writeAction: { value in
                DispatchQueue.main.async {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(value, forType: .string)
                }
            },
            clearAction: {
                DispatchQueue.main.async {
                    NSPasteboard.general.clearContents()
                }
            }
        )

        self.masterKeyring = keyring
        self.vault = vault
        self.migratingStore = migratingStore
        self.passkeyStore = PasskeyCredentialStore()
        self.deviceKeyStore = deviceStore
        self.localDeviceKeyProvider = SoftwareDeviceKeyProvider()
        self.loginBridgeStore = bridgeStore
        self.cloudKitRelay = ckRelay
        self.inMemoryRelay = memRelay
        self.hybridOrchestrator = orchestrator
        self.auditLog = auditLog
        self.localAuthenticator = localAuth
        self.swiftailProvider = swiftail
        self.clipboardManager = clipboard

        let queue = ApprovalQueueController(
            localAuthenticator: localAuth,
            timeoutSeconds: 95
        )
        self.approvalQueue = queue

        let daemon = DaemonService(
            store: migratingStore,
            auditLog: auditLog,
            localAuthenticator: localAuth,
            remoteChannel: orchestrator,
            swiftailProvider: swiftail,
            interactiveApproval: queue,
            interactiveSecretEntry: NativeGUIEntryAdapter(),
            loginBridgeStore: bridgeStore,
            masterKeyringStore: keyring,
            settings: loadedSettings,
            initiallyUnlocked: false,
            onVaultDidMutate: {
                // Daemon/CLI vault mutations: coalesced silent sync on the main actor.
                Task { @MainActor in
                    KCSecretMacAppModel.shared?.autoSyncIfEnabled()
                }
            }
        )
        self.daemonService = daemon
        self.ipcServer = UnixSocketIPCServer(onClientDisconnect: { daemon.handleClientDisconnect($0) }) { request, peer in
            daemon.handle(request, peer: peer)
        }

        queue.setQueueObserver { [weak self] items in
            Task { @MainActor [weak self] in
                self?.pendingApprovals = items
            }
        }

        swiftail.setSnapshotObserver { [weak self] snapshot in
            Task { @MainActor [weak self] in
                self?.swiftailSnapshot = snapshot
            }
        }

        // Immediately zeroize cached Master Keys and revoke active Capability Leases when the Mac locks or sleeps.
        let wsObs = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.screensDidSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.lock()
            }
        }
        let resignObs = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.lock()
            }
        }
        let distObs = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                // Revoke UI automation leases first and explicitly; the existing vault lock below is unchanged.
                self?.daemonService.revokeUIAppLeases(reason: "Mac screen locked")
                self?.lock()
                MacApprovalPanelController.shared.close()
            }
        }
        let unlockObs = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsUnlocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.settings.cloudKitSyncEnabled {
                    self.refreshRemoteRelayRequests(silent: true)
                }
            }
        }
        self.lockObservers = [wsObs, resignObs, distObs, unlockObs]

        self.foregroundObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.syncOnForegroundIfNeeded()
            }
        }

        startIPCServer()
        refresh()
        Self.shared = self
        if loadedSettings.cloudKitSyncEnabled {
            registerCloudKitSubscriptions()
            refreshRemoteRelayRequests(silent: true)
            syncVaultNow(silent: true)
        } else {
            Task.detached { [vault] in
                _ = try? vault.rewrapLegacyMasterKeyRecordsIfNeeded()
            }
        }
        startPeriodicSyncFallback()
    }

    deinit {
        periodicSyncTask?.cancel()
        for obs in lockObservers {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
            DistributedNotificationCenter.default().removeObserver(obs)
        }
        if let foregroundObserver {
            NotificationCenter.default.removeObserver(foregroundObserver)
        }
    }

    // MARK: - Auto sync triggers

    /// Triggers a silent CloudKit sync when CloudKit sync is enabled. Safe to call at any frequency.
    func autoSyncIfEnabled() {
        guard settings.cloudKitSyncEnabled else { return }
        syncVaultNow(silent: true)
    }

    private func registerCloudKitSubscriptions() {
        let relay = cloudKitRelay
        Task.detached {
            do {
                try relay.registerSilentSubscriptions()
            } catch {
                fputs("[kc-secret] CloudKit registerSilentSubscriptions failed: \(error.localizedDescription)\n", stderr)
            }
        }
    }

    private func syncOnForegroundIfNeeded() {
        guard settings.cloudKitSyncEnabled else { return }
        if let last = lastSyncedAt, Date().timeIntervalSince(last) < Self.foregroundSyncThrottle { return }
        syncVaultNow(silent: true)
    }

    private func currentVaultModificationDate() -> Date? {
        let attrs = try? FileManager.default.attributesOfItem(atPath: vault.vaultURL.path)
        return attrs?[.modificationDate] as? Date
    }

    /// Every 60 s: sync when `vault.v2.json` changed since the last sync (standalone CLI writes)
    /// or when the last sync is older than `periodicPullInterval` (missed push).
    private func startPeriodicSyncFallback() {
        periodicSyncTask?.cancel()
        periodicSyncTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: Self.periodicCheckInterval * 1_000_000_000)
                guard !Task.isCancelled, let self else { return }
                guard self.settings.cloudKitSyncEnabled else { continue }
                self.refreshRemoteRelayRequests(silent: true)
                guard !self.isSyncingCloudKit else { continue }
                let modified = self.currentVaultModificationDate()
                let changed = modified != self.lastSeenVaultModificationDate
                let stale = self.lastSyncedAt.map { Date().timeIntervalSince($0) >= Self.periodicPullInterval } ?? true
                if changed || stale {
                    self.syncVaultNow(silent: true)
                }
            }
        }
    }

    var filteredRecords: [SecretRecordMetadata] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return records }
        return records.filter { meta in
            meta.title.lowercased().contains(query)
                || (meta.envKey?.lowercased().contains(query) ?? false)
                || (meta.domain?.lowercased().contains(query) ?? false)
                || (meta.username?.lowercased().contains(query) ?? false)
                || meta.tags.contains(where: { $0.lowercased().contains(query) })
                || (meta.notes?.lowercased().contains(query) ?? false)
        }
    }

    func setBanner(_ kind: MacStatusBannerKind, _ text: String) {
        statusBanner = MacStatusBannerMessage(kind: kind, text: text)
    }

    func dismissBanner() {
        statusBanner = nil
    }

    func startIPCServer() {
        do {
            try ipcServer.start()
        } catch {
            setBanner(.error, "로컬 연결 서버를 시작하지 못했습니다: \(error.localizedDescription)")
        }
    }

    func refresh() {
        records = (try? vault.listRecords()) ?? []
        passkeys = passkeyStore.list()
        bridgedItems = loginBridgeStore.list()
        pairedDevices = deviceKeyStore.list().filter { $0.deviceID != localDeviceID }
        activeLeaseCount = daemonService.leaseRegistry.activeCount()
        auditEntries = auditLog.recentEntries(limit: 100)
        pendingApprovals = approvalQueue.pendingItems()
        swiftailSnapshot = swiftailProvider.currentSnapshot()
    }

    func deletePasskey(_ descriptor: PasskeyCredentialDescriptor) {
        _ = passkeyStore.delete(credentialID: descriptor.credentialID)
        setBanner(.info, "'\(descriptor.label)' 패스키를 삭제했습니다.")
        refresh()
    }

    func unlock() {
        Task.detached { [localAuthenticator] in
            do {
                _ = try localAuthenticator.authenticate(reason: "kc-secret 보관함 잠금 해제")
                await MainActor.run {
                    self.isUnlocked = true
                    self.daemonService.setUnlocked(true)
                    self.statusBanner = nil
                    self.refresh()
                    self.autoSyncIfEnabled()
                }
            } catch {
                await MainActor.run {
                    self.setBanner(.error, "잠금 해제에 실패했습니다: \(error.localizedDescription)")
                }
            }
        }
    }

    /// Unlocks KCSecretMac solely via iPhone Face ID / FIDO signature (zero Mac password or auth code).
    func unlockWithRemoteIOS() {
        guard !isUnlocked, !isWaitingForRemoteUnlock else { return }
        guard hybridOrchestrator.isAvailable else {
            setBanner(.error, "등록된 iPhone 신뢰 기기가 없습니다. 먼저 iPhone에서 CloudKit 동기화를 실행해 주세요.")
            return
        }
        isWaitingForRemoteUnlock = true
        setBanner(.info, "iPhone으로 Face ID 잠금 해제 푸시를 보냈습니다. iPhone에서 승인해 주세요.")
        let orchestrator = hybridOrchestrator
        let requesterID = localDeviceID
        Task.detached {
            do {
                let req = ApprovalRequest(
                    keys: ["KCSecretMac"],
                    action: "unlock_mac_vault",
                    reason: "Mac 보관함 잠금 해제 (iPhone Face ID)",
                    commandSummary: "KCSecretMac 보관함 열기",
                    callerProcess: "KCSecretMac",
                    requiredAuthLevel: .standard,
                    allowRemoteUnlock: true,
                    preferRemoteUnlock: true,
                    requesterDeviceID: requesterID,
                    allowWatchHighRiskApprovals: false
                )
                let decision = try orchestrator.requestApproval(req)
                await MainActor.run {
                    self.isWaitingForRemoteUnlock = false
                    switch decision {
                    case .approved:
                        self.isUnlocked = true
                        self.daemonService.setUnlocked(true)
                        self.refresh()
                        self.setBanner(.success, "iPhone Face ID 인증으로 Mac 보관함 잠금을 해제했습니다.")
                        self.autoSyncIfEnabled()
                    case .denied(let reason):
                        self.setBanner(.error, "iPhone에서 잠금 해제가 거절되었습니다: \(reason ?? "사용자 취소")")
                    case .timedOut:
                        self.setBanner(.error, "iPhone Face ID 승인 대기 시간이 초과되었습니다.")
                    case .unavailable(let reason):
                        self.setBanner(.error, "원격 잠금 해제 불가: \(reason)")
                    }
                }
            } catch {
                await MainActor.run {
                    self.isWaitingForRemoteUnlock = false
                    self.setBanner(.error, "원격 잠금 해제 오류: \(error.localizedDescription)")
                }
            }
        }
    }

    func lock() {
        isUnlocked = false
        daemonService.setUnlocked(false)
        clipboardManager.clearNow()
        refresh()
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
        ttlMinutes: Int?,
        preservingID: UUID? = nil
    ) -> SecretRecordMetadata? {
        let cleanedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedEnv = envKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedEnv: String? = cleanedEnv.isEmpty ? nil : cleanedEnv
        let cleanedDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedDomain: String? = cleanedDomain.isEmpty
            ? nil
            : (WebDomainPolicy.normalizeDomain(cleanedDomain, extractFromURL: true) ?? cleanedDomain.lowercased())
        let cleanedUsername = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedUsername: String? = cleanedUsername.isEmpty ? nil : cleanedUsername
        let tags = tagsRaw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let expiresAt = ttlMinutes.flatMap { $0 > 0 ? Date().addingTimeInterval(TimeInterval($0 * 60)) : nil }
        let policy = SecretPolicy(expiresAt: expiresAt, oneTime: oneTime, authLevel: authLevel)
        let resolvedTitle = cleanedTitle.isEmpty ? cleanedEnv : cleanedTitle

        do {
            let saved = try vault.putRecord(
                title: resolvedTitle,
                envKey: resolvedEnv,
                secret: secretValue,
                domain: normalizedDomain,
                username: resolvedUsername,
                tags: tags,
                notes: notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : notes,
                policy: policy,
                preservingID: preservingID
            )
            auditLog.record(AuditEntry(
                action: preservingID == nil ? "vault_save" : "vault_update",
                keys: [resolvedEnv ?? resolvedTitle],
                callerProcess: "KCSecretMac",
                outcome: .saved
            ))
            let verb = preservingID == nil ? "저장했습니다" : "수정했습니다"
            setBanner(.success, "'\(resolvedTitle)' 항목을 \(verb).\(settings.cloudKitSyncEnabled ? " (CloudKit 자동 동기화 중)" : "")")
            refresh()
            if settings.cloudKitSyncEnabled {
                syncVaultNow(silent: true)
            }
            return saved
        } catch {
            setBanner(.error, "저장하지 못했습니다: \(error.localizedDescription)")
            return nil
        }
    }

    func deleteRecord(_ record: SecretRecordMetadata) {
        do {
            _ = try vault.delete(name: record.primaryLookupName)
            auditLog.record(AuditEntry(
                action: "vault_delete",
                keys: [record.primaryLookupName],
                callerProcess: "KCSecretMac",
                outcome: .deleted
            ))
            setBanner(.info, "'\(record.title)' 항목을 삭제했습니다.")
            refresh()
            if settings.cloudKitSyncEnabled {
                syncVaultNow(silent: true)
            }
        } catch {
            setBanner(.error, "삭제하지 못했습니다: \(error.localizedDescription)")
        }
    }

    func copySecretWithAutoClear(_ record: SecretRecordMetadata) {
        let alreadyUnlocked = isUnlocked
        let requireReauth = !alreadyUnlocked || record.policy.effectiveAuthLevel == .strict
        let canUseRemote = hybridOrchestrator.isAvailable && settings.allowRemoteIOSUnlock
        let orchestrator = hybridOrchestrator
        let requesterID = localDeviceID

        if requireReauth && canUseRemote {
            setBanner(.info, "'\(record.title)' 복사를 위해 iPhone Face ID 승인을 요청했습니다.")
        }

        Task.detached { [localAuthenticator, vault, clipboardManager, auditLog] in
            do {
                let method: ApprovalAuthMethod
                if !requireReauth {
                    method = .cachedSession
                } else if canUseRemote {
                    let req = ApprovalRequest(
                        keys: [record.primaryLookupName],
                        action: "clipboard_copy",
                        reason: "'\(record.title)' 값을 클립보드에 복사",
                        commandSummary: "클립보드 복사 (30초 자동 삭제)",
                        callerProcess: "KCSecretMac",
                        requiredAuthLevel: record.policy.effectiveAuthLevel,
                        allowRemoteUnlock: true,
                        preferRemoteUnlock: true,
                        requesterDeviceID: requesterID,
                        allowWatchHighRiskApprovals: false
                    )
                    let decision = try orchestrator.requestApproval(req)
                    guard case let .approved(m, _, _, _) = decision else {
                        await MainActor.run {
                            self.setBanner(.error, "iPhone Face ID 승인이 완료되지 않아 복사를 취소했습니다.")
                        }
                        return
                    }
                    method = m
                } else {
                    method = try localAuthenticator.authenticate(reason: "'\(record.title)' 값을 클립보드에 복사")
                }

                guard let value = try vault.get(name: record.primaryLookupName) else {
                    await MainActor.run {
                        self.setBanner(.error, "'\(record.title)' 값을 보관함에서 찾지 못했습니다.")
                    }
                    return
                }
                clipboardManager.copySecret(value)
                auditLog.record(AuditEntry(
                    action: "clipboard_copy",
                    keys: [record.primaryLookupName],
                    callerProcess: "KCSecretMac",
                    outcome: .copied,
                    authMethod: method
                ))
                await MainActor.run {
                    self.lastCopiedRecordID = record.id
                    self.setBanner(.success, "'\(record.title)' 복사됨 · 30초 후 클립보드 자동 삭제")
                    self.refresh()
                }
                try? await Task.sleep(for: .seconds(3))
                await MainActor.run {
                    if self.lastCopiedRecordID == record.id {
                        self.lastCopiedRecordID = nil
                    }
                }
            } catch {
                await MainActor.run {
                    self.setBanner(.error, "복사가 취소되었습니다: \(error.localizedDescription)")
                }
            }
        }
    }

    func revealSecretValue(for record: SecretRecordMetadata, completion: @escaping @MainActor (String?) -> Void) {
        let alreadyUnlocked = isUnlocked
        let requireReauth = !alreadyUnlocked || record.policy.effectiveAuthLevel == .strict
        let canUseRemote = hybridOrchestrator.isAvailable && settings.allowRemoteIOSUnlock
        let orchestrator = hybridOrchestrator
        let requesterID = localDeviceID

        if requireReauth && canUseRemote {
            setBanner(.info, "'\(record.title)' 값을 표시하려면 iPhone Face ID에서 승인해 주세요.")
        }

        Task.detached { [localAuthenticator, vault] in
            do {
                if requireReauth {
                    if canUseRemote {
                        let req = ApprovalRequest(
                            keys: [record.primaryLookupName],
                            action: "reveal_secret",
                            reason: "'\(record.title)' 값 표시",
                            commandSummary: "보관함 상세 보기",
                            callerProcess: "KCSecretMac",
                            requiredAuthLevel: record.policy.effectiveAuthLevel,
                            allowRemoteUnlock: true,
                            preferRemoteUnlock: true,
                            requesterDeviceID: requesterID,
                            allowWatchHighRiskApprovals: false
                        )
                        let decision = try orchestrator.requestApproval(req)
                        guard case .approved = decision else {
                            await MainActor.run {
                                self.setBanner(.error, "승인이 취소되어 값을 표시하지 않았습니다.")
                                completion(nil)
                            }
                            return
                        }
                    } else {
                        _ = try localAuthenticator.authenticate(reason: "'\(record.title)' 값 표시")
                    }
                }
                let value = try vault.get(name: record.primaryLookupName)
                await MainActor.run {
                    completion(value)
                }
            } catch {
                await MainActor.run {
                    self.setBanner(.error, "값을 불러오지 못했습니다: \(error.localizedDescription)")
                    completion(nil)
                }
            }
        }
    }

    /// True while the Mac login screen is showing (screen locked).
    nonisolated static func isScreenLocked() -> Bool {
        guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        return (dict["CGSSessionScreenIsLocked"] as? Bool) ?? false
    }

    var pendingApprovalCount: Int {
        pendingApprovals.count + remoteIncomingRequests.count
    }

    private var activePanelRequestIDs: Set<UUID> {
        Set(pendingApprovals.map(\.id)).union(remoteIncomingRequests.map(\.request.id))
    }

    func presentPendingApprovalPanelIfNeeded() {
        MacApprovalPanelController.shared.show(model: self)
    }

    fileprivate func dismissPendingApprovalPanel() {
        dismissedPanelRequestIDs = activePanelRequestIDs
    }

    private func updateApprovalPanel(previousRequestIDs: Set<UUID>) {
        let activeIDs = activePanelRequestIDs
        dismissedPanelRequestIDs.formIntersection(activeIDs)
        let controller = MacApprovalPanelController.shared
        let hasNewRequest = activeIDs.contains { !previousRequestIDs.contains($0) && !dismissedPanelRequestIDs.contains($0) }
        if activeIDs.isEmpty || Self.isScreenLocked() {
            controller.close()
        } else if hasNewRequest {
            controller.show(model: self)
        }
    }

    func resolveApproval(_ item: PendingApprovalItem, action: ApprovalCardAction) {
        Task.detached { [approvalQueue] in
            _ = approvalQueue.resolve(requestID: item.id, action: action)
            await MainActor.run {
                self.refresh()
            }
        }
    }

    func updateRemoteSettings() {
        let wasEnabled = cloudKitRelayFlag.enabled
        cloudKitRelayFlag.enabled = settings.cloudKitSyncEnabled
        if settings.cloudKitSyncEnabled && !wasEnabled {
            registerCloudKitSubscriptions()
            refreshRemoteRelayRequests(silent: true)
            syncVaultNow(silent: true)
        }
        daemonService.updateSettings(settings)
        if let encoded = try? JSONEncoder().encode(settings) {
            UserDefaults.standard.set(encoded, forKey: DefaultsKey.remoteSettings)
        }
    }

    func revokeAllLeases() {
        daemonService.leaseRegistry.revokeAll(reason: "owner_manual_revoke_all")
        refresh()
        setBanner(.info, "모든 활성 Capability Lease를 즉시 폐기했습니다.")
    }

    func enrollBridgeItem(vaultKeyName: String, service: String, account: String, itemClass: String) {
        guard isUnlocked else {
            setBanner(.error, "보관함 잠금을 먼저 해제하세요.")
            return
        }
        do {
            _ = try loginBridgeStore.enroll(
                vaultKeyName: vaultKeyName,
                service: service,
                account: account,
                itemClass: itemClass,
                vaultStore: vault,
                isUnlocked: true
            )
            refresh()
            setBanner(.success, "macOS 로그인 키체인 '\(service)' 항목을 브리지 허용 목록에 추가했습니다.")
        } catch {
            setBanner(.error, "키체인 브리지 등록 실패: \(error.localizedDescription)")
        }
    }

    func syncBridgeDrift() {
        do {
            let res = try loginBridgeStore.detectAndSyncDrift(vaultStore: vault, isUnlocked: isUnlocked)
            refresh()
            setBanner(.success, "키체인 변경 검사 완료 (감지 \(res.driftCount)건, 동기화 \(res.syncedCount)건).")
        } catch {
            setBanner(.error, "브리지 동기화 실패: \(error.localizedDescription)")
        }
    }

    func removeBridgeItem(_ entry: LoginKeychainBridgeEntry) {
        do {
            try loginBridgeStore.remove(vaultKeyName: entry.vaultKeyName)
            refresh()
            setBanner(.info, "'\(entry.vaultKeyName)' 브리지 연결을 해제했습니다.")
        } catch {
            setBanner(.error, "해제 실패: \(error.localizedDescription)")
        }
    }

    func removePairedDevice(_ device: DeviceKeyDescriptor) {
        _ = deviceKeyStore.delete(deviceID: device.deviceID)
        refresh()
        setBanner(.info, "'\(device.deviceName)' 기기 등록을 해제했습니다.")
    }

    func refreshRemoteRelayRequests(silent: Bool = false) {
        let syncCloudKit = settings.cloudKitSyncEnabled
        let transport: any CloudKitApprovalRelayTransport = syncCloudKit ? cloudKitRelay : inMemoryRelay
        let myID = localDeviceID
        let myName = localHostName
        let myKeyProvider = localDeviceKeyProvider
        let store = deviceKeyStore
        Task.detached { [transport] in
            do {
                if syncCloudKit, let pubKey = try? myKeyProvider.publicKeyX963() {
                    let selfDescriptor = DeviceKeyDescriptor(
                        deviceID: myID,
                        deviceName: myName,
                        publicKeyX963: pubKey
                    )
                    try? transport.publishTrustedDevice(selfDescriptor)
                }
                let discovered = (try? transport.fetchTrustedDevices()) ?? []
                var registeredRemoteCount = 0
                for dev in discovered where dev.deviceID != myID {
                    store.save(dev)
                    registeredRemoteCount += 1
                }

                let raws = try transport.fetchPendingApprovalRequests(since: nil)
                let dec = JSONDecoder()
                dec.dateDecodingStrategy = .iso8601
                let now = Date()
                let decoded = raws.compactMap { raw -> HybridApprovalDispatchEnvelope? in
                    guard let envelope = try? dec.decode(HybridApprovalDispatchEnvelope.self, from: raw),
                          envelope.request.requesterDeviceID != myID,
                          envelope.request.hasValidProxyAuthScope,
                          envelope.request.expiresAt > now
                    else { return nil }
                    return envelope
                }
                await MainActor.run {
                    guard self.settings.cloudKitSyncEnabled == syncCloudKit else { return }
                    self.pairedDevices = self.deviceKeyStore.list().filter { $0.deviceID != self.localDeviceID }
                    self.remoteIncomingRequests = decoded
                    if !silent {
                        self.setBanner(
                            .info,
                            "교차 기기 대기 요청 \(decoded.count)건을 확인했습니다 (신뢰 기기 \(registeredRemoteCount)대 동기화)."
                        )
                    }
                }
            } catch {
                await MainActor.run {
                    if !silent {
                        self.setBanner(.error, "교차 기기 요청 확인 실패: \(error.localizedDescription)")
                    }
                }
            }
        }
    }

    func requestProxyAuthFromOtherDevice(reason: String) {
        guard !isRequestingProxyAuth else { return }
        guard settings.cloudKitSyncEnabled, hybridOrchestrator.isAvailable else {
            let message = "CloudKit에 연결된 다른 신뢰 기기가 필요합니다."
            proxyAuthStatus = message
            setBanner(.error, message)
            return
        }

        let trimmedReason = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedReason = trimmedReason.isEmpty ? "본인 확인 대리인증" : trimmedReason
        let domain = localHostName
        let request = ApprovalRequest(
            keys: [],
            action: "proxy_auth",
            domain: domain,
            reason: cleanedReason,
            commandSummary: cleanedReason,
            callerProcess: "KCSecretMac",
            requiredAuthLevel: .standard,
            allowRemoteUnlock: true,
            preferRemoteUnlock: true,
            requesterDeviceID: localDeviceID,
            leaseScopeDigest: ApprovalRequest.proxyAuthScopeDigest(domain: domain, reason: cleanedReason)
        )
        activeProxyAuthRequestID = request.id
        isRequestingProxyAuth = true
        proxyAuthStatus = nil
        let item = DispatchWorkItem { [weak self, hybridOrchestrator] in
            let result: (MacStatusBannerKind, String)
            do {
                switch try hybridOrchestrator.requestApproval(request) {
                case .approved(_, _, _, let deviceName):
                    if let deviceName {
                        result = (.success, "'\(deviceName)'에서 대리인증 완료")
                    } else {
                        result = (.error, "대리인증 응답에서 승인 기기를 확인할 수 없습니다.")
                    }
                case .denied:
                    result = (.info, "다른 기기에서 대리인증 요청을 거절했습니다.")
                case .timedOut:
                    result = (.info, "대리인증 요청 시간이 초과되었습니다.")
                case .unavailable:
                    result = (.error, "대리인증을 요청할 수 있는 신뢰 기기가 없습니다.")
                }
            } catch {
                result = (.error, "대리인증 요청 실패: \(error.localizedDescription)")
            }
            DispatchQueue.main.async { [weak self] in
                guard let self, self.activeProxyAuthRequestID == request.id else { return }
                self.activeProxyAuthRequestID = nil
                self.proxyAuthWork = nil
                self.isRequestingProxyAuth = false
                self.proxyAuthStatus = result.1
                self.setBanner(result.0, result.1)
            }
        }
        let completion = DispatchGroup()
        proxyAuthWork = (item, completion)
        proxyAuthQueue.async(group: completion, execute: item)
    }

    func cancelProxyAuthRequest() {
        guard let requestID = activeProxyAuthRequestID, let work = proxyAuthWork else { return }
        work.item.cancel()
        activeProxyAuthRequestID = nil
        proxyAuthWork = nil
        isRequestingProxyAuth = false
        proxyAuthStatus = nil
        setBanner(.info, "대리인증 요청을 취소했습니다.")

        DispatchQueue.global(qos: .userInitiated).async { [hybridOrchestrator, completion = work.completion] in
            // Cancellation can arrive before the worker registers the request with the arbiter.
            repeat {
                hybridOrchestrator.cancelPending(requestID: requestID)
                if hybridOrchestrator.arbiter.currentDecision(for: requestID) != nil { return }
            } while completion.wait(timeout: .now() + .milliseconds(20)) == .timedOut
        }
    }

    func respondToCrossMacRequest(_ envelope: HybridApprovalDispatchEnvelope, approve: Bool) {
        let requestID = envelope.request.id
        guard envelope.request.requesterDeviceID != localDeviceID,
              envelope.request.hasValidProxyAuthScope else { return }
        guard envelope.request.expiresAt > Date() else {
            setBanner(.info, "이미 만료된 요청입니다.")
            return
        }
        guard remoteRespondingRequestIDs.insert(requestID).inserted else { return }
        let transport: any CloudKitApprovalRelayTransport = settings.cloudKitSyncEnabled ? cloudKitRelay : inMemoryRelay
        let myID = localDeviceID
        let provider = localDeviceKeyProvider
        Task.detached {
            do {
                if approve {
                    guard !Self.isScreenLocked() else { throw LocalAuthError.cancelled }
                    _ = try SystemLocalAuthenticator().authenticate(reason: envelope.request.displayReason)
                    guard !Self.isScreenLocked() else { throw LocalAuthError.cancelled }
                }
                guard envelope.request.expiresAt > Date() else { throw RemoteApprovalVerificationError.expired }

                var dekBoxes: [HPKEDEKBox]? = nil
                if approve, let macPub = envelope.request.macEphemeralPublicKey {
                    let digest = CanonicalRequestDigest.compute(for: envelope.request, challengeNonce: envelope.challengeNonce)
                    var boxes: [HPKEDEKBox] = []
                    for desc in envelope.request.wrappedDEKs {
                        if var rawDEK = try? self.vault.unwrapDEK(for: desc.recordID, descriptor: desc) {
                            defer { MemoryZeroizer.zeroize(&rawDEK) }
                            let box = try HPKEDEKCrypto.sealDEK(
                                dekData: rawDEK,
                                recordID: desc.recordID,
                                masterKeyID: desc.masterKeyID,
                                macEphemeralPublicKey: macPub,
                                requestDigest: digest,
                                responderDeviceID: myID
                            )
                            boxes.append(box)
                        }
                    }
                    if !boxes.isEmpty { dekBoxes = boxes }
                }
                let signed = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
                    for: envelope.request,
                    deviceID: myID,
                    deviceClass: .mac,
                    action: approve ? .approve : .deny,
                    challengeNonce: envelope.challengeNonce,
                    unwrappedDEKs: dekBoxes,
                    using: provider
                )
                let enc = JSONEncoder()
                enc.dateEncodingStrategy = .iso8601
                _ = try transport.commitApprovalResponseCAS(
                    requestID: envelope.request.id,
                    responseData: try enc.encode(signed),
                    expectedChangeTag: nil
                )
                await MainActor.run {
                    self.remoteRespondingRequestIDs.remove(requestID)
                    self.remoteIncomingRequests.removeAll { $0.request.id == requestID }
                    self.setBanner(.success, "다른 기기에 \(approve ? "승인" : "거절") 응답을 보냈습니다.")
                }
            } catch LocalAuthError.cancelled {
                await MainActor.run {
                    self.remoteRespondingRequestIDs.remove(requestID)
                    self.setBanner(.info, "Mac 인증이 취소되었습니다. 요청은 계속 대기 중입니다.")
                }
            } catch CloudKitTransportError.serverRecordChanged {
                await MainActor.run {
                    self.remoteRespondingRequestIDs.remove(requestID)
                    self.remoteIncomingRequests.removeAll { $0.request.id == requestID }
                    self.setBanner(.info, "다른 기기에서 이미 응답했습니다.")
                }
            } catch {
                await MainActor.run {
                    self.remoteRespondingRequestIDs.remove(requestID)
                    self.setBanner(.error, "교차 기기 응답 실패: \(error.localizedDescription)")
                }
            }
        }
    }

    /// Single-flight CloudKit E2EE vault sync. A request that arrives while a sync is running is
    /// coalesced into exactly one trailing silent sync, so no local write is left unsynced.
    func syncVaultNow(silent: Bool = false, forceUploadAll: Bool = false) {
        if isSyncingCloudKit {
            pendingSyncAfterCurrent = true
            pendingForceUploadAfterCurrent = pendingForceUploadAfterCurrent || forceUploadAll
            return
        }
        isSyncingCloudKit = true
        let syncCloudKit = settings.cloudKitSyncEnabled
        let transport: any CloudKitApprovalRelayTransport = syncCloudKit ? cloudKitRelay : inMemoryRelay
        let myID = localDeviceID
        let myName = localHostName
        let myKeyProvider = localDeviceKeyProvider
        let store = deviceKeyStore
        let shouldPublishSelf = syncCloudKit && (!didPublishTrustedDeviceThisSession || !silent)
        // Captured before the sync runs, so a CLI write that lands mid-sync still differs from this value.
        let modificationDateBeforeSync = currentVaultModificationDate()
        Task.detached { [vault] in
            _ = try? vault.rewrapLegacyMasterKeyRecordsIfNeeded()
            do {
                var published = false
                if shouldPublishSelf, let pubKey = try? myKeyProvider.publicKeyX963() {
                    let selfDescriptor = DeviceKeyDescriptor(
                        deviceID: myID,
                        deviceName: myName,
                        publicKeyX963: pubKey
                    )
                    published = (try? transport.publishTrustedDevice(selfDescriptor)) != nil
                }
                let discovered = (try? transport.fetchTrustedDevices()) ?? []
                var registeredRemoteCount = 0
                for dev in discovered where dev.deviceID != myID {
                    store.save(dev)
                    registeredRemoteCount += 1
                }

                let summary = try VaultCloudKitSyncEngine.synchronize(
                    vault: vault,
                    transport: transport,
                    forceUploadAll: forceUploadAll
                )
                await MainActor.run {
                    if published { self.didPublishTrustedDeviceThisSession = true }
                    self.lastSyncedAt = Date()
                    self.lastSeenVaultModificationDate = modificationDateBeforeSync
                    self.finishSync()
                    self.refresh()
                    if !silent {
                        self.setBanner(
                            .success,
                            "CloudKit E2EE 동기화 완료 (업로드 \(summary.uploadedCount) · 수신 \(summary.receivedCount) · 신뢰 기기 \(registeredRemoteCount)대)"
                        )
                    }
                }
            } catch {
                await MainActor.run {
                    self.finishSync()
                    if !silent {
                        self.setBanner(.error, "동기화 실패: \(error.localizedDescription)")
                    }
                }
            }
        }
    }

    /// Clears the in-flight flag and launches one trailing silent sync when requests arrived meanwhile.
    private func finishSync() {
        isSyncingCloudKit = false
        guard pendingSyncAfterCurrent else { return }
        let force = pendingForceUploadAfterCurrent
        pendingSyncAfterCurrent = false
        pendingForceUploadAfterCurrent = false
        syncVaultNow(silent: true, forceUploadAll: force)
    }

    func toggleSwiftail() {
        if swiftailSnapshot.state == .stopped || swiftailSnapshot.state == .failed {
            do {
                try swiftailProvider.start()
                setBanner(.info, "원격 연결을 시작하고 있습니다...")
            } catch {
                setBanner(.error, "원격 연결을 시작하지 못했습니다: \(error.localizedDescription)")
            }
        } else {
            swiftailProvider.stop()
            setBanner(.info, "원격 연결을 중지했습니다.")
        }
    }

    func generatePairingInvite() {
        let dnsName = swiftailSnapshot.fqdn ?? swiftailProvider.configuration.hostname
        let keyPair = E2EEChannelCrypto.generateKeyPair()
        let invite = PairingInvitePayload(
            hostDisplayName: localHostName,
            hostDNSName: dnsName,
            hostE2EEPublicKey: keyPair.publicKey.rawRepresentation
        )
        do {
            let link = try PairingInviteCodec.encode(invite)
            activePairingPrivateKey = keyPair
            activePairingInvite = invite
            pairingLinkPreview = link
            // Display host pairing fingerprint until the remote device returns its public key for bilateral SAS verification.
            pairingSASCode = "양방향 대기 (\(invite.pairingID.uuidString.prefix(4)))"
            pairingQRImage = PairingQRCodeRenderer.render(text: link, pixelSize: 512, quietZoneModules: 4)
            didCopyPairingLink = false
            setBanner(.success, "새 연결 QR과 초대 링크를 생성했습니다. 5분 안에 iPhone/iPad/Mac에서 스캔하세요.")
        } catch {
            setBanner(.error, "연결 초대 생성 실패: \(error.localizedDescription)")
        }
    }

    func completePairingHandshake(iosPublicKey: Data, deviceName: String, deviceID: UUID = UUID()) {
        guard let invite = activePairingInvite else {
            setBanner(.error, "먼저 QR 초대를 생성해 주세요.")
            return
        }
        do {
            let rawSAS = try invite.computeBilateralSAS(iosPublicKey: iosPublicKey)
            let formatted = PairingInviteCodec.formatSAS(rawSAS)
            pairingSASCode = formatted
            let descriptor = DeviceKeyDescriptor(
                deviceID: deviceID,
                deviceName: deviceName,
                publicKeyX963: iosPublicKey
            )
            deviceKeyStore.save(descriptor)
            refresh()
            setBanner(.success, "'\(deviceName)' 기기 등록 및 양방향 SAS 확인 완료: \(formatted)")
        } catch {
            setBanner(.error, "양방향 페어링 코드 계산 실패: \(error.localizedDescription)")
        }
    }

    func copyPairingLink() {
        guard let link = pairingLinkPreview, !link.isEmpty else { return }
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(link, forType: .string)
        didCopyPairingLink = true
        setBanner(.success, "초대 링크를 클립보드에 복사했습니다. iPhone에서 붙여넣어 연결하세요.")
    }
}

private struct NativeGUIEntryAdapter: InteractiveSecretEntryHandler {
    private let prompt = NativeSecurePromptProvider()

    func requestSecretEntry(keyName: String, reason: String?, peer: IPCPeerContext) -> String? {
        let contextReason = [
            reason,
            "요청 앱: \(peer.processName) (PID \(peer.pid))",
        ].compactMap { $0 }.joined(separator: "\n")
        return try? prompt.promptSecret(keyName: keyName, reason: contextReason)
    }
}

/// Floating, non-activating panel that shows pending approvals so they can be approved with Touch ID,
/// Apple Watch, or the Mac password without opening the menu-bar popover.
@MainActor
final class MacApprovalPanelController: NSObject, NSWindowDelegate {
    static let shared = MacApprovalPanelController()

    private var panel: NSPanel?
    private weak var model: KCSecretMacAppModel?

    func show(model: KCSecretMacAppModel) {
        guard model.pendingApprovalCount > 0, !KCSecretMacAppModel.isScreenLocked() else { return }
        self.model = model
        let panel = panel ?? makePanel(model: model)
        self.panel = panel
        if !panel.isVisible { panel.center() }
        panel.orderFrontRegardless()
    }

    func close() {
        panel?.orderOut(nil)
    }

    func windowWillClose(_ notification: Notification) {
        model?.dismissPendingApprovalPanel()
    }

    private func makePanel(model: KCSecretMacAppModel) -> NSPanel {
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 420, height: 300),
            styleMask: [.titled, .closable, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.title = "kc-secret Mac 승인 요청"
        panel.delegate = self
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.contentView = NSHostingView(rootView: MacApprovalPanelView(model: model))
        return panel
    }
}

private struct MacApprovalPanelView: View {
    @ObservedObject var model: KCSecretMacAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Touch ID, Apple Watch 또는 Mac 암호로 승인할 수 있습니다.")
                .font(.caption)
                .foregroundStyle(.secondary)
            if let banner = model.statusBanner {
                MacStatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
            }
            ScrollView {
                VStack(spacing: 8) {
                    ForEach(model.pendingApprovals) { item in
                        MacApprovalCardView(item: item, model: model)
                    }
                    ForEach(model.remoteIncomingRequests, id: \.request.id) { envelope in
                        CrossDeviceProxyApprovalCardView(envelope: envelope, model: model)
                    }
                }
            }
        }
        .padding(14)
        .frame(width: 420)
        .frame(minHeight: 160, maxHeight: 480)
    }
}

private final class KCSecretMacAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        KCSecretMacBrandIcon.applyApplicationIcon()
        NSApplication.shared.registerForRemoteNotifications()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Task { @MainActor in
            KCSecretMacAppModel.shared?.presentPendingApprovalPanelIfNeeded()
        }
        return true
    }

    func application(_ application: NSApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        fputs("[kc-secret] Remote notification registration failed: \(error.localizedDescription)\n", stderr)
    }

    func application(_ application: NSApplication, didReceiveRemoteNotification userInfo: [String: Any]) {
        let kind = CloudKitNotificationRouter.classify(userInfo: userInfo)
        Task { @MainActor in
            guard let model = KCSecretMacAppModel.shared else { return }
            switch kind {
            case .vaultChanged, .unknown:
                model.autoSyncIfEnabled()
            case .approvalRelayChanged:
                guard model.settings.cloudKitSyncEnabled else { return }
                model.refreshRemoteRelayRequests(silent: true)
            }
        }
    }
}

@main
struct KCSecretMacApp: App {
    @NSApplicationDelegateAdaptor(KCSecretMacAppDelegate.self) private var appDelegate
    @StateObject private var model = KCSecretMacAppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(model: model)
                .frame(width: 380, height: 500)
        } label: {
            Label(
                model.pendingApprovalCount == 0 ? "kc-secret" : "kc-secret (\(model.pendingApprovalCount))",
                systemImage: model.pendingApprovalCount == 0 ? "key.fill" : "exclamationmark.shield.fill"
            )
        }
        .menuBarExtraStyle(.window)

        Window("kc-secret 보관함 및 설정", id: "vault-window") {
            VaultAndSettingsView(model: model)
                .frame(minWidth: 840, minHeight: 580)
        }
        .defaultSize(width: 940, height: 640)
    }
}

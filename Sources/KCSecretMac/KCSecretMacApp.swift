import AppKit
import CoreGraphics
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import SwiftUI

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

@MainActor
final class KCSecretMacAppModel: ObservableObject {
    @Published var isUnlocked: Bool = false
    @Published var selectedWindowTab: Int = 0
    @Published var searchText: String = ""
    @Published var records: [SecretRecordMetadata] = []
    @Published var pendingApprovals: [PendingApprovalItem] = []
    @Published var auditEntries: [AuditEntry] = []
    @Published var passkeys: [PasskeyCredentialDescriptor] = []
    @Published var settings: RemoteSecuritySettings = RemoteSecuritySettings()
    @Published var swiftailSnapshot: SwiftailNodeSnapshot = SwiftailNodeSnapshot()
    @Published var statusBanner: MacStatusBannerMessage?
    @Published var pairingQRImage: CGImage?
    @Published var pairingLinkPreview: String?
    @Published var activePairingInvite: PairingInvitePayload?
    @Published var pairingSASCode: String?
    @Published var didCopyPairingLink: Bool = false

    let vault: EncryptedVaultStore
    let migratingStore: MigratingSecretStore
    let passkeyStore: PasskeyCredentialStore
    let auditLog: AuditLogStore
    let localAuthenticator: SystemLocalAuthenticator
    let swiftailProvider: SwiftailTransportProvider
    let approvalQueue: ApprovalQueueController
    let daemonService: DaemonService
    let ipcServer: UnixSocketIPCServer
    let clipboardManager: AutoClearingClipboardManager

    init() {
        let vault = EncryptedVaultStore()
        let migratingStore = MigratingSecretStore(primary: vault, legacy: KeychainSecretStore())
        let auditLog = AuditLogStore()
        let localAuth = SystemLocalAuthenticator()
        let swiftail = SwiftailTransportProvider()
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

        self.vault = vault
        self.migratingStore = migratingStore
        self.passkeyStore = PasskeyCredentialStore()
        self.auditLog = auditLog
        self.localAuthenticator = localAuth
        self.swiftailProvider = swiftail
        self.clipboardManager = clipboard

        let queue = ApprovalQueueController(
            localAuthenticator: localAuth,
            timeoutSeconds: 120
        )
        self.approvalQueue = queue

        let daemon = DaemonService(
            store: migratingStore,
            auditLog: auditLog,
            localAuthenticator: localAuth,
            swiftailProvider: swiftail,
            interactiveApproval: queue,
            interactiveSecretEntry: NativeGUIEntryAdapter()
        )
        self.daemonService = daemon
        self.ipcServer = UnixSocketIPCServer { request, peer in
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

        startIPCServer()
        refresh()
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
                }
            } catch {
                await MainActor.run {
                    self.setBanner(.error, "잠금 해제에 실패했습니다: \(error.localizedDescription)")
                }
            }
        }
    }

    func lock() {
        isUnlocked = false
        daemonService.setUnlocked(false)
        clipboardManager.clearNow()
    }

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
        ttlMinutes: Int?
    ) {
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
            _ = try vault.putRecord(
                title: resolvedTitle,
                envKey: resolvedEnv,
                secret: secretValue,
                domain: normalizedDomain,
                username: resolvedUsername,
                tags: tags,
                notes: notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : notes,
                policy: policy
            )
            auditLog.record(AuditEntry(
                action: "vault_save",
                keys: [resolvedEnv ?? resolvedTitle],
                callerProcess: "KCSecretMac",
                outcome: .saved
            ))
            setBanner(.success, "'\(resolvedTitle)' 항목을 보관함에 저장했습니다.")
            refresh()
        } catch {
            setBanner(.error, "저장하지 못했습니다: \(error.localizedDescription)")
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
        } catch {
            setBanner(.error, "삭제하지 못했습니다: \(error.localizedDescription)")
        }
    }

    func copySecretWithAutoClear(_ record: SecretRecordMetadata) {
        Task.detached { [localAuthenticator, vault, clipboardManager, auditLog] in
            do {
                let method = try localAuthenticator.authenticate(reason: "'\(record.title)' 값을 클립보드에 복사")
                guard let value = try vault.get(name: record.primaryLookupName) else { return }
                clipboardManager.copySecret(value)
                auditLog.record(AuditEntry(
                    action: "clipboard_copy",
                    keys: [record.primaryLookupName],
                    callerProcess: "KCSecretMac",
                    outcome: .copied,
                    authMethod: method
                ))
                await MainActor.run {
                    self.setBanner(.success, "'\(record.title)' 복사됨 (30초 후 클립보드 자동 삭제)")
                    self.refresh()
                }
            } catch {
                await MainActor.run {
                    self.setBanner(.error, "복사가 취소되었습니다: \(error.localizedDescription)")
                }
            }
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
        daemonService.updateSettings(settings)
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
        let hostName = Host.current().localizedName ?? "Mac"
        let dnsName = swiftailSnapshot.fqdn ?? swiftailProvider.configuration.hostname
        let keyPair = E2EEChannelCrypto.generateKeyPair()
        let invite = PairingInvitePayload(
            hostDisplayName: hostName,
            hostDNSName: dnsName,
            hostE2EEPublicKey: keyPair.publicKey.rawRepresentation
        )
        do {
            let link = try PairingInviteCodec.encode(invite)
            activePairingInvite = invite
            pairingLinkPreview = link
            pairingSASCode = invite.formattedSASCode
            pairingQRImage = PairingQRCodeRenderer.render(text: link, pixelSize: 512, quietZoneModules: 4)
            didCopyPairingLink = false
            setBanner(.success, "새 연결 QR과 6자리 코드(\(invite.formattedSASCode))를 생성했습니다. 5분 안에 iPhone에서 스캔하세요.")
        } catch {
            setBanner(.error, "연결 초대 생성 실패: \(error.localizedDescription)")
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

private final class KCSecretMacAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        KCSecretMacBrandIcon.applyApplicationIcon()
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
                model.pendingApprovals.isEmpty ? "kc-secret" : "kc-secret (\(model.pendingApprovals.count))",
                systemImage: model.pendingApprovals.isEmpty ? "key.fill" : "exclamationmark.shield.fill"
            )
        }
        .menuBarExtraStyle(.window)

        Window("kc-secret 보관함 및 설정", id: "vault-window") {
            VaultAndSettingsView(model: model)
                .frame(minWidth: 720, minHeight: 520)
        }
    }
}

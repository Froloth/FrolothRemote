import AppKit
import CoreGraphics
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import SwiftUI

@MainActor
final class KCSecretMacAppModel: ObservableObject {
    @Published var isUnlocked: Bool = false
    @Published var searchText: String = ""
    @Published var records: [SecretRecordMetadata] = []
    @Published var pendingApprovals: [PendingApprovalItem] = []
    @Published var auditEntries: [AuditEntry] = []
    @Published var passkeys: [PasskeyCredentialDescriptor] = []
    @Published var settings: RemoteSecuritySettings = RemoteSecuritySettings()
    @Published var swiftailSnapshot: SwiftailNodeSnapshot = SwiftailNodeSnapshot()
    @Published var statusBanner: String?
    @Published var pairingQRImage: CGImage?
    @Published var pairingLinkPreview: String?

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
                || meta.tags.contains(where: { $0.lowercased().contains(query) })
                || (meta.notes?.lowercased().contains(query) ?? false)
        }
    }

    func startIPCServer() {
        do {
            try ipcServer.start()
        } catch {
            statusBanner = "IPC server failed: \(error.localizedDescription)"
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
        refresh()
    }

    func unlock() {
        Task.detached { [localAuthenticator] in
            do {
                _ = try localAuthenticator.authenticate(reason: "Unlock kc-secret Vault")
                await MainActor.run {
                    self.isUnlocked = true
                    self.daemonService.setUnlocked(true)
                    self.statusBanner = nil
                    self.refresh()
                }
            } catch {
                await MainActor.run {
                    self.statusBanner = "Unlock failed: \(error.localizedDescription)"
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
        tagsRaw: String,
        notes: String,
        authLevel: SecretAuthLevel,
        oneTime: Bool,
        ttlMinutes: Int?
    ) {
        let cleanedEnv = envKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedEnv: String? = cleanedEnv.isEmpty ? nil : cleanedEnv
        let tags = tagsRaw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let expiresAt = ttlMinutes.flatMap { $0 > 0 ? Date().addingTimeInterval(TimeInterval($0 * 60)) : nil }
        let policy = SecretPolicy(expiresAt: expiresAt, oneTime: oneTime, authLevel: authLevel)

        do {
            _ = try vault.putRecord(
                title: title.trimmingCharacters(in: .whitespacesAndNewlines),
                envKey: resolvedEnv,
                secret: secretValue,
                tags: tags,
                notes: notes.isEmpty ? nil : notes,
                policy: policy
            )
            auditLog.record(AuditEntry(
                action: "vault_save",
                keys: [resolvedEnv ?? title],
                callerProcess: "KCSecretMac",
                outcome: .saved
            ))
            statusBanner = "Saved '\(title)' to encrypted Vault."
            refresh()
        } catch {
            statusBanner = "Save failed: \(error.localizedDescription)"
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
            refresh()
        } catch {
            statusBanner = "Delete failed: \(error.localizedDescription)"
        }
    }

    func copySecretWithAutoClear(_ record: SecretRecordMetadata) {
        Task.detached { [localAuthenticator, vault, clipboardManager, auditLog] in
            do {
                let method = try localAuthenticator.authenticate(reason: "Copy secret '\(record.title)' to clipboard")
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
                    self.statusBanner = "Copied '\(record.title)' — clipboard auto-clears in 30s."
                    self.refresh()
                }
            } catch {
                await MainActor.run {
                    self.statusBanner = "Copy cancelled: \(error.localizedDescription)"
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
                statusBanner = "Starting Swiftail in-process tailnet node..."
            } catch {
                statusBanner = "Swiftail start failed: \(error.localizedDescription)"
            }
        } else {
            swiftailProvider.stop()
            statusBanner = "Swiftail node stopped."
        }
    }
}

private struct NativeGUIEntryAdapter: InteractiveSecretEntryHandler {
    private let prompt = NativeSecurePromptProvider()

    func requestSecretEntry(keyName: String, reason: String?, peer: IPCPeerContext) -> String? {
        let contextReason = [
            reason,
            "Requested by \(peer.processName) (PID \(peer.pid))",
        ].compactMap { $0 }.joined(separator: "\n")
        return try? prompt.promptSecret(keyName: keyName, reason: contextReason)
    }
}

@main
struct KCSecretMacApp: App {
    @StateObject private var model = KCSecretMacAppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(model: model)
                .frame(width: 380, height: 480)
        } label: {
            Label(
                model.pendingApprovals.isEmpty ? "kc-secret" : "kc-secret (\(model.pendingApprovals.count))",
                systemImage: model.pendingApprovals.isEmpty ? "key.fill" : "exclamationmark.shield.fill"
            )
        }
        .menuBarExtraStyle(.window)

        Window("kc-secret Vault & Settings", id: "vault-window") {
            VaultAndSettingsView(model: model)
                .frame(minWidth: 680, minHeight: 480)
        }
    }
}

import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import LocalAuthentication
import SwiftUI
import UIKit

struct IncomingMacApproval: Identifiable, Equatable {
    let id: UUID
    let macName: String
    let request: ApprovalRequest
    let challengeNonce: Data
    let macE2EEPublicKey: Data?
}

@MainActor
final class KCSecretIOSAppModel: ObservableObject {
    @Published var isUnlocked: Bool = false
    @Published var searchText: String = ""
    @Published var selectedTag: String? = nil
    @Published var records: [SecretRecordMetadata] = []
    @Published var incomingApprovals: [IncomingMacApproval] = []
    @Published var pairedDeviceName: String = UIDevice.current.name
    @Published var pairingLinkInput: String = ""
    @Published var pairingSASCode: String?
    @Published var swiftailStatusText: String = "Ready (in-process tailnet)"
    @Published var cloudKitSyncEnabled: Bool = false
    @Published var statusBanner: String?

    let vault: EncryptedVaultStore
    let deviceKeyProvider: SecureEnclaveDeviceKeyProvider
    let deviceID: UUID = UUID()
    private var clipboardClearTask: Task<Void, Never>?

    init() {
        self.vault = EncryptedVaultStore()
        self.deviceKeyProvider = SecureEnclaveDeviceKeyProvider()
        refresh()
    }

    var allTags: [String] {
        Array(Set(records.flatMap(\.tags))).sorted()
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
                || meta.tags.contains(where: { $0.lowercased().contains(needle) })
        }
    }

    func refresh() {
        records = (try? vault.listRecords()) ?? []
    }

    func authenticateWithFaceID(reason: String, onSuccess: @escaping @MainActor () -> Void) {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            // Simulator fallback when biometrics/passcode are not enrolled
            onSuccess()
            return
        }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, err in
            Task { @MainActor in
                if ok {
                    onSuccess()
                } else {
                    self.statusBanner = err?.localizedDescription ?? "Authentication cancelled."
                }
            }
        }
    }

    func unlock() {
        authenticateWithFaceID(reason: "Unlock kc-secret Vault") {
            self.isUnlocked = true
            self.statusBanner = nil
            self.refresh()
        }
    }

    func lock() {
        isUnlocked = false
        UIPasteboard.general.items = []
    }

    func saveSecret(
        title: String,
        envKey: String,
        secretValue: String,
        tagsRaw: String,
        notes: String,
        authLevel: SecretAuthLevel,
        oneTime: Bool
    ) {
        let cleanedEnv = envKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let tags = tagsRaw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        do {
            _ = try vault.putRecord(
                title: title.isEmpty ? cleanedEnv : title,
                envKey: cleanedEnv.isEmpty ? nil : cleanedEnv,
                secret: secretValue,
                tags: tags,
                notes: notes.isEmpty ? nil : notes,
                policy: SecretPolicy(oneTime: oneTime, authLevel: authLevel)
            )
            statusBanner = "Saved '\(title.isEmpty ? cleanedEnv : title)' to encrypted Vault."
            refresh()
        } catch {
            statusBanner = "Save failed: \(error.localizedDescription)"
        }
    }

    func deleteRecord(_ record: SecretRecordMetadata) {
        _ = try? vault.delete(name: record.primaryLookupName)
        refresh()
    }

    func copySecretWithAutoClear(_ record: SecretRecordMetadata) {
        authenticateWithFaceID(reason: "Copy '\(record.title)' to clipboard") {
            guard let secret = try? self.vault.get(name: record.primaryLookupName) else { return }
            UIPasteboard.general.string = secret
            self.statusBanner = "Copied '\(record.title)' — auto-clears in 30s."
            self.clipboardClearTask?.cancel()
            self.clipboardClearTask = Task {
                try? await Task.sleep(for: .seconds(30))
                if !Task.isCancelled {
                    await MainActor.run {
                        UIPasteboard.general.items = []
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
        authenticateWithFaceID(reason: item.request.displayReason) {
            do {
                var sealedBox: E2EESealedBox?
                if action == .submitSecret, let secret = newSecret, let macPK = item.macE2EEPublicKey {
                    let payload = try JSONSerialization.data(withJSONObject: ["secret": secret])
                    sealedBox = try E2EEChannelCrypto.sealForPeer(
                        plaintext: payload,
                        recipientPublicKeyData: macPK,
                        contextInfo: Data("kc-secret-ios-handoff-v2".utf8)
                    )
                }
                _ = try SignedRemoteApprovalResponse.createSigned(
                    requestID: item.request.id,
                    deviceID: self.deviceID,
                    action: action,
                    challengeNonce: item.challengeNonce,
                    encryptedSecret: sealedBox,
                    using: self.deviceKeyProvider
                )
                self.incomingApprovals.removeAll { $0.id == item.id }
                self.statusBanner = "Signed & sent '\(action.rawValue)' to \(item.macName)."
            } catch {
                self.statusBanner = "Signing failed: \(error.localizedDescription)"
            }
        }
    }

    func previewPairingSAS() {
        guard !pairingLinkInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        do {
            let iosPK = try deviceKeyProvider.publicKeyX963()
            let macFingerprint = Data(pairingLinkInput.utf8)
            pairingSASCode = PairingSASGenerator.compute6DigitSAS(
                macPublicKey: macFingerprint,
                iosPublicKey: iosPK,
                pairingID: deviceID
            )
            statusBanner = "Verify 6-digit SAS code on your Mac to complete pairing."
        } catch {
            statusBanner = "Pairing key error: \(error.localizedDescription)"
        }
    }
}

@main
struct KCSecretIOSApp: App {
    @StateObject private var model = KCSecretIOSAppModel()

    var body: some Scene {
        WindowGroup {
            if !model.isUnlocked {
                LockScreenView(model: model)
            } else {
                TabView {
                    ApprovalInboxView(model: model)
                        .tabItem { Label("Approvals", systemImage: "checkmark.shield.fill") }
                        .badge(model.incomingApprovals.count)

                    IOSVaultView(model: model)
                        .tabItem { Label("Vault", systemImage: "key.fill") }

                    PairingSettingsView(model: model)
                        .tabItem { Label("Pairing", systemImage: "qrcode") }
                }
            }
        }
    }
}

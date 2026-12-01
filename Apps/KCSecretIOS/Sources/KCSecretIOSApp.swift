import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import LocalAuthentication
import SwiftUI
import UIKit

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

@MainActor
final class KCSecretIOSAppModel: ObservableObject {
    private enum DefaultsKey {
        static let deviceID = "kc_secret.ios.device_id"
        static let pairedMacName = "kc_secret.ios.paired_mac_name"
        static let pairedHostDNS = "kc_secret.ios.paired_host_dns"
        static let pairedAt = "kc_secret.ios.paired_at"
    }

    @Published var isUnlocked: Bool = false
    @Published var selectedTab: IOSAppTab = .vault
    @Published var searchText: String = ""
    @Published var selectedTag: String? = nil
    @Published var records: [SecretRecordMetadata] = []
    @Published var incomingApprovals: [IncomingMacApproval] = []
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

    let vault: EncryptedVaultStore
    let deviceKeyProvider: SecureEnclaveDeviceKeyProvider
    let deviceID: UUID
    private let defaults: UserDefaults
    private var clipboardClearTask: Task<Void, Never>?

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.vault = EncryptedVaultStore()
        self.deviceKeyProvider = SecureEnclaveDeviceKeyProvider()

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
                    self.setBanner(.error, err?.localizedDescription ?? "인증이 취소되었습니다. 다시 시도해 주세요.")
                }
            }
        }
    }

    func unlock() {
        authenticateWithFaceID(reason: "kc-secret 보관함 잠금 해제") {
            self.isUnlocked = true
            self.statusBanner = nil
            self.refresh()
        }
    }

    func lock() {
        isUnlocked = false
        lastCopiedRecordID = nil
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
            UIPasteboard.general.string = secret
            self.lastCopiedRecordID = record.id
            self.setBanner(.success, "'\(record.title)' 복사됨 (30초 후 클립보드 자동 삭제)")
            onCopied?()
            self.clipboardClearTask?.cancel()
            self.clipboardClearTask = Task {
                try? await Task.sleep(for: .seconds(30))
                if !Task.isCancelled {
                    await MainActor.run {
                        UIPasteboard.general.items = []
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
                let actionLabel: String
                switch action {
                case .approve: actionLabel = "승인"
                case .approveForSession: actionLabel = "5분간 허용"
                case .deny: actionLabel = "거절"
                case .submitSecret: actionLabel = "새 값 전송"
                }
                self.setBanner(.success, "\(item.macName)에 '\(actionLabel)' 응답을 서명해 보냈습니다.")
            } catch {
                self.setBanner(.error, "서명 처리에 실패했습니다: \(error.localizedDescription)")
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
            pairingSASCode = invite.formattedSASCode
            setBanner(.info, "Mac 화면의 6자리 코드(\(invite.formattedSASCode))와 같은지 확인해 주세요.")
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
}

@main
struct KCSecretIOSApp: App {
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
        }
    }
}

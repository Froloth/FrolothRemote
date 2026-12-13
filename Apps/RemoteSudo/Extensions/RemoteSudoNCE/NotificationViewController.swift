import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import Observation
import OSLog
import SwiftUI
import UIKit
import UserNotifications
import UserNotificationsUI

private let nceLog = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "nce")

/// Read-only placeholder authenticator for `ApprovalInbox` inside `RemoteSudoNCE`.
/// iOS forbids presenting `LAContext` biometric UI inside `UNNotificationContentExtension`
/// (`LAError.notInteractive`), so interactive approval actions hand off to `RemoteSudoIOS`.
private struct ExtensionReadOnlyAuthenticator: UserPresenceAuthenticator {
    func authenticate(reason: String) async throws -> ApprovalAuthMethod {
        throw NSError(
            domain: "dev.oozoofrog.RemoteSudo.nce",
            code: -1004,
            userInfo: [NSLocalizedDescriptionKey: "앱에서 Face ID 인증을 완료하세요."]
        )
    }
}

private struct ReadOnlyDeviceSigner: DeviceSigningKeyProvider {
    let base: SecureEnclaveDeviceKeyProvider
    var usesSecureEnclave: Bool { base.usesSecureEnclave }
    func publicKeyX963() throws -> Data { try base.publicKeyX963() }
    func sign(_ payload: Data) throws -> Data {
        throw DeviceKeyError.signingFailed("Extension hands off signing to main app")
    }
}

@MainActor @Observable
final class PushApprovalExtensionModel {
    enum Phase: Equatable {
        case loading
        case needsSetup
        case syncDisabled
        case empty
        case loadFailed(String)
        case ready(InboxItem)
        case handingOff(InboxItem, PushApprovalActionID)
    }

    var phase: Phase = .loading
    var inlineError: String?
    var fallbackTitle: String = "RemoteSudo 승인 요청"
    var fallbackBody: String = "Mac에서 보안 키 접근 승인을 요청했습니다."

    private let deviceClass: AppleDeviceClass = UIDevice.current.userInterfaceIdiom == .pad ? .iPad : .iPhone
    private let identityStore = SharedDeviceIdentityStore()
    private var settings = DeviceSettings()
    private var inbox: ApprovalInbox?
    private var loadTask: Task<Void, Never>?

    var onHandoffRequested: ((PushApprovalHandoff) -> Void)?
    var onOpenAppRequested: (() -> Void)?
    var onLayoutChanged: (() -> Void)?

    func load(notification: UNNotification) {
        let content = notification.request.content
        if !content.title.isEmpty { fallbackTitle = content.title }
        if !content.body.isEmpty { fallbackBody = content.body }
        reload()
    }

    func reload() {
        loadTask?.cancel()
        inlineError = nil
        phase = .loading
        onLayoutChanged?()

        loadTask = Task { [weak self] in
            guard let self else { return }
            await self.performLoad()
        }
    }

    private func performLoad() async {
        guard let deviceID = identityStore.loadDeviceID() else {
            phase = .needsSetup
            onLayoutChanged?()
            return
        }
        let loadedSettings = identityStore.loadDeviceSettings() ?? DeviceSettings()
        settings = loadedSettings
        guard loadedSettings.cloudKitSyncEnabled else {
            phase = .syncDisabled
            onLayoutChanged?()
            return
        }

        let inbox = ensureInbox(deviceID: deviceID)
        do {
            try await inbox.refresh(forceTrailing: true)
            if inbox.items.isEmpty {
                try await Task.sleep(for: .milliseconds(900))
                try await inbox.refresh(forceTrailing: true)
            }
            if let first = inbox.items.first {
                phase = .ready(first)
            } else {
                phase = .empty
            }
        } catch is CancellationError {
            return
        } catch {
            phase = .loadFailed(inbox.lastRefreshError ?? error.localizedDescription)
        }
        onLayoutChanged?()
    }

    func availableActions(for item: InboxItem) -> [PushApprovalActionID] {
        var actions = PushApprovalActionID.availableActions(
            for: item.presentation, deviceClass: deviceClass, settings: settings
        )
        if inlineError != nil, !actions.contains(.openApp) {
            actions.append(.openApp)
        }
        return actions
    }

    func triggerAction(_ actionID: PushApprovalActionID) {
        if actionID == .openApp {
            identityStore.clearPendingPushHandoff()
            onOpenAppRequested?()
            return
        }
        guard let item = currentItem else {
            onOpenAppRequested?()
            return
        }
        let handoff = PushApprovalHandoff(requestID: item.id, action: actionID)
        let saved = identityStore.savePendingPushHandoff(handoff)
        nceLog.notice("NCE handing off action=\(actionID.rawValue, privacy: .public) request=\(item.id.uuidString, privacy: .public) saved=\(saved, privacy: .public)")
        inlineError = nil
        phase = .handingOff(item, actionID)
        onLayoutChanged?()
        onHandoffRequested?(handoff)
    }

    func prepareHandoff(for actionID: PushApprovalActionID) -> PushApprovalHandoff? {
        guard actionID != .openApp, let item = currentItem else { return nil }
        let handoff = PushApprovalHandoff(requestID: item.id, action: actionID)
        _ = identityStore.savePendingPushHandoff(handoff)
        return handoff
    }

    private var currentItem: InboxItem? {
        switch phase {
        case .ready(let item), .handingOff(let item, _): item
        default: inbox?.items.first
        }
    }

    func blockReason(for item: InboxItem) -> String? {
        item.presentation.blockReason(deviceClass: deviceClass, settings: settings)
    }

    private func ensureInbox(deviceID: UUID) -> ApprovalInbox {
        if let inbox { return inbox }
        let group = KeychainMasterKeyringStore.resolveAccessGroup()
        let keyring = KeychainMasterKeyringStore(accessGroup: group, allowLocalOSSFallback: true)
        #if targetEnvironment(simulator)
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: true)
        #else
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: false)
        #endif
        let signer = ReadOnlyDeviceSigner(base: baseSigner)
        let identity = DeviceIdentity(
            id: deviceID,
            name: UIDevice.current.name,
            deviceClass: deviceClass,
            signer: signer
        )
        let relay = CloudKitPrivateDatabaseTransport()
        let created = ApprovalInbox(
            vault: EncryptedVaultStore(keyringStore: keyring),
            identity: identity,
            authenticator: ExtensionReadOnlyAuthenticator(),
            trustedDirectory: TrustedDeviceDirectory(),
            transportSelector: RelayTransportSelector(cloudKitTransport: relay),
            settings: { [weak self] in self?.settings ?? DeviceSettings() },
            status: StatusFeed()
        )
        self.inbox = created
        return created
    }
}

private struct PushApprovalCardView: View {
    let model: PushApprovalExtensionModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch model.phase {
            case .loading:
                loadingView
            case .needsSetup:
                VStack(alignment: .leading, spacing: 10) {
                    infoView(
                        icon: "iphone.badge.exclamationmark",
                        tint: .orange,
                        title: "초기 동기화가 필요합니다",
                        detail: "RemoteSudo 앱을 한 번 열어 기기 식별자를 연결하면 푸시에서 바로 승인할 수 있습니다."
                    )
                    openAppButton
                }
            case .syncDisabled:
                VStack(alignment: .leading, spacing: 10) {
                    infoView(
                        icon: "icloud.slash",
                        tint: .secondary,
                        title: "CloudKit 동기화 꺼짐",
                        detail: "앱의 Mac 연결 탭에서 CloudKit 자동 동기화를 켜세요."
                    )
                    openAppButton
                }
            case .empty:
                infoView(
                    icon: "checkmark.shield",
                    tint: .secondary,
                    title: "대기 중인 요청이 없습니다",
                    detail: "이미 처리되었거나 시간이 만료된 요청입니다."
                )
            case .loadFailed(let reason):
                VStack(alignment: .leading, spacing: 10) {
                    infoView(
                        icon: "exclamationmark.icloud",
                        tint: .red,
                        title: "승인 요청을 불러오지 못했습니다",
                        detail: reason
                    )
                    HStack(spacing: 8) {
                        Button {
                            model.reload()
                        } label: {
                            Label("다시 불러오기", systemImage: "arrow.clockwise")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        openAppButton
                    }
                }
            case .ready(let item):
                approvalCard(item: item, busyMessage: nil)
            case .handingOff(let item, let action):
                approvalCard(
                    item: item,
                    busyMessage: action == .deny ? "RemoteSudo에서 거절 처리 중…" : "RemoteSudo에서 Face ID 확인 중…"
                )
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
    }

    private var loadingView: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(model.fallbackTitle).font(.headline)
            Text(model.fallbackBody).font(.subheadline).foregroundStyle(.secondary)
            HStack(spacing: 8) {
                ProgressView()
                Text("승인 요청 세부 정보를 불러오는 중…")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 4)
        }
    }

    private func infoView(icon: String, tint: Color, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.title2)
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.headline)
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
            }
        }
    }

    private func approvalCard(item: InboxItem, busyMessage: String?) -> some View {
        let presentation = item.presentation
        let request = item.envelope.request
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: presentation.systemImage)
                    .font(.title3)
                    .foregroundStyle(.green)
                Text(presentation.actionTitle)
                    .font(.headline)
                Spacer()
                if request.requiresHighAssuranceApproval {
                    Text("엄격")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.orange.opacity(0.16), in: Capsule())
                        .foregroundStyle(.orange)
                }
            }

            if !presentation.targetSummary.isEmpty {
                Text(presentation.targetSummary)
                    .font(.subheadline.weight(.medium))
                    .lineLimit(3)
            }

            VStack(alignment: .leading, spacing: 4) {
                metaRow("요청 기기", presentation.requesterLabel)
                if let caller = request.callerProcess, !caller.isEmpty {
                    metaRow("요청 앱", caller)
                }
                if let directory = request.workingDirectory, !directory.isEmpty {
                    metaRow("작업 경로", directory)
                }
                HStack {
                    Text("남은 시간").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Text(request.expiresAt, style: .relative)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            if let block = model.blockReason(for: item) {
                Label(block, systemImage: "lock.fill")
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }

            if let error = model.inlineError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote)
                    .foregroundStyle(.red)
            }

            if let busyMessage {
                HStack(spacing: 8) {
                    ProgressView()
                    Text(busyMessage).font(.footnote.weight(.medium))
                }
                .padding(.top, 4)
            } else {
                actionButtons(for: item)
                    .padding(.top, 4)
            }
        }
    }

    @ViewBuilder
    private func actionButtons(for item: InboxItem) -> some View {
        let actions = model.availableActions(for: item)
        VStack(spacing: 8) {
            if actions.contains(.approve) {
                Button {
                    model.triggerAction(.approve)
                } label: {
                    Label(PushApprovalActionID.approve.title, systemImage: PushApprovalActionID.approve.systemImage)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                .controlSize(.regular)
            }

            HStack(spacing: 8) {
                if actions.contains(.approveSession) {
                    Button {
                        model.triggerAction(.approveSession)
                    } label: {
                        Label(
                            PushApprovalActionID.approveSession.title,
                            systemImage: PushApprovalActionID.approveSession.systemImage
                        )
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                }

                if actions.contains(.openApp) {
                    Button {
                        model.triggerAction(.openApp)
                    } label: {
                        Label(
                            PushApprovalActionID.openApp.title,
                            systemImage: PushApprovalActionID.openApp.systemImage
                        )
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                }

                if actions.contains(.deny) {
                    Button(role: .destructive) {
                        model.triggerAction(.deny)
                    } label: {
                        Label(PushApprovalActionID.deny.title, systemImage: PushApprovalActionID.deny.systemImage)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                }
            }
        }
    }

    private var openAppButton: some View {
        Button {
            model.triggerAction(.openApp)
        } label: {
            Label(PushApprovalActionID.openApp.title, systemImage: PushApprovalActionID.openApp.systemImage)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
    }

    private func metaRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(.caption)
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}

@MainActor
final class NotificationViewController: UIViewController, @MainActor UNNotificationContentExtension {
    private let model = PushApprovalExtensionModel()
    private var hostingController: UIHostingController<PushApprovalCardView>?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        model.onHandoffRequested = { [weak self] handoff in
            self?.handoffToMainApp(handoff)
        }
        model.onOpenAppRequested = { [weak self] in
            self?.extensionContext?.performNotificationDefaultAction()
        }
        model.onLayoutChanged = { [weak self] in
            DispatchQueue.main.async {
                self?.updatePreferredHeight()
            }
        }

        let host = UIHostingController(rootView: PushApprovalCardView(model: model))
        host.view.backgroundColor = .clear
        host.view.translatesAutoresizingMaskIntoConstraints = false
        addChild(host)
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        host.didMove(toParent: self)
        hostingController = host
        preferredContentSize = CGSize(width: view.bounds.width, height: 220)
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        updatePreferredHeight()
    }

    func didReceive(_ notification: UNNotification) {
        model.load(notification: notification)
        updatePreferredHeight()
    }

    func didReceive(
        _ response: UNNotificationResponse,
        completionHandler completion: @escaping (UNNotificationContentExtensionResponseOption) -> Void
    ) {
        guard let actionID = PushApprovalActionID(rawValue: response.actionIdentifier) else {
            completion(.dismissAndForwardAction)
            return
        }
        if actionID == .openApp {
            extensionContext?.performNotificationDefaultAction()
            completion(.dismiss)
            return
        }
        if let handoff = model.prepareHandoff(for: actionID), let url = handoff.url() {
            nonisolated(unsafe) let finish = completion
            extensionContext?.open(url) { [weak self] opened in
                Task { @MainActor in
                    if !opened {
                        self?.extensionContext?.performNotificationDefaultAction()
                    }
                    finish(.dismiss)
                }
            }
            return
        }
        extensionContext?.performNotificationDefaultAction()
        completion(.dismiss)
    }

    private func handoffToMainApp(_ handoff: PushApprovalHandoff) {
        guard let context = extensionContext else { return }
        if let url = handoff.url() {
            context.open(url) { [weak self] opened in
                Task { @MainActor in
                    nceLog.notice("NCE extensionContext.open(\(url.absoluteString, privacy: .public)) opened=\(opened, privacy: .public)")
                    if !opened {
                        self?.extensionContext?.performNotificationDefaultAction()
                    }
                    self?.extensionContext?.dismissNotificationContentExtension()
                }
            }
        } else {
            context.performNotificationDefaultAction()
            context.dismissNotificationContentExtension()
        }
    }

    private func updatePreferredHeight() {
        guard let hostView = hostingController?.view else { return }
        let width = view.bounds.width > 0 ? view.bounds.width : 360
        let target = hostView.systemLayoutSizeFitting(
            CGSize(width: width, height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .required,
            verticalFittingPriority: .fittingSizeLevel
        )
        let clampedHeight = min(max(target.height, 130), 380)
        if abs(preferredContentSize.height - clampedHeight) > 1 {
            preferredContentSize = CGSize(width: width, height: clampedHeight)
        }
    }
}

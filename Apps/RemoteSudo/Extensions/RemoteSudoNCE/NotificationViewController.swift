import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDesign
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
    private(set) var fidoPasskeyAvailable: Bool = false
    private(set) var fidoRelyingPartyID: String?

    private let deviceClass: AppleDeviceClass = UIDevice.current.userInterfaceIdiom == .pad ? .iPad : .iPhone
    private let identityStore = SharedDeviceIdentityStore()
    private var settings = DeviceSettings()
    private var inbox: ApprovalInbox?
    private var loadTask: Task<Void, Never>?
    private var targetRequestID: UUID?

    var onHandoffRequested: ((PushApprovalHandoff) -> Void)?
    var onOpenAppRequested: (() -> Void)?
    var onLayoutChanged: (() -> Void)?

    func load(notification: UNNotification) {
        let content = notification.request.content
        if !content.title.isEmpty { fallbackTitle = content.title }
        if !content.body.isEmpty { fallbackBody = content.body }
        targetRequestID = CloudKitNotificationRouter.parse(userInfo: content.userInfo).requestID
            ?? CloudKitPushMetadata.parseRequestID(fromThreadIdentifier: content.threadIdentifier)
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
        let fidoProfile = identityStore.loadFIDOPasskeyProfile()
        fidoPasskeyAvailable = fidoProfile != nil
        fidoRelyingPartyID = fidoProfile?.rpID ?? identityStore.loadFIDORelyingPartyID()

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
            let matched = targetRequestID.flatMap { id in
                inbox.items.first(where: { $0.id == id })
            }
            if let item = matched ?? inbox.items.first {
                phase = .ready(item)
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
            for: item.presentation,
            deviceClass: deviceClass,
            settings: settings,
            fidoPasskeyAvailable: fidoPasskeyAvailable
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
        let handoff = PushApprovalHandoff(envelope: item.envelope, action: actionID)
        let saved = identityStore.savePendingPushHandoff(handoff)
        nceLog.notice("NCE handing off action=\(actionID.rawValue, privacy: .public) request=\(item.id.uuidString, privacy: .public) saved=\(saved, privacy: .public)")
        inlineError = nil
        phase = .handingOff(item, actionID)
        onLayoutChanged?()
        onHandoffRequested?(handoff)
    }

    func prepareHandoff(for actionID: PushApprovalActionID) -> PushApprovalHandoff? {
        guard actionID != .openApp, let item = currentItem else { return nil }
        let handoff = PushApprovalHandoff(envelope: item.envelope, action: actionID)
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
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            switch model.phase {
            case .loading:
                loadingView
            case .needsSetup:
                statusPlate(
                    icon: "iphone.badge.exclamationmark",
                    tone: .warning,
                    badge: "초기 설정",
                    title: "초기 동기화가 필요합니다",
                    detail: "RemoteSudo 앱을 한 번 열어 기기를 연결하면 알림에서 바로 승인할 수 있습니다."
                ) {
                    openAppButton
                }
            case .syncDisabled:
                statusPlate(
                    icon: "icloud.slash",
                    tone: .neutral,
                    badge: "동기화 꺼짐",
                    title: "iCloud 자동 동기화 꺼짐",
                    detail: "앱의 설정에서 CloudKit 자동 동기화를 켜면 알림에서 승인할 수 있습니다."
                ) {
                    openAppButton
                }
            case .empty:
                statusPlate(
                    icon: "checkmark.shield.fill",
                    tone: .success,
                    badge: "처리 완료",
                    title: "대기 중인 요청이 없습니다",
                    detail: "이미 다른 기기에서 처리되었거나 시간이 만료된 요청입니다."
                ) {
                    EmptyView()
                }
            case .loadFailed(let reason):
                statusPlate(
                    icon: "exclamationmark.icloud.fill",
                    tone: .danger,
                    badge: "불러오기 실패",
                    title: "승인 요청을 불러오지 못했습니다",
                    detail: reason
                ) {
                    HStack(spacing: DesignTokens.Spacing.sm) {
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
                    busyMessage: handoffMessage(for: action)
                )
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(DesignTokens.Spacing.md)
        .background(DesignTokens.Colors.canvas)
    }

    private func handoffMessage(for action: PushApprovalActionID) -> String {
        switch action {
        case .approveFIDO: "RemoteSudo에서 패스키(FIDO) 확인 중…"
        case .deny: "RemoteSudo에서 거절 처리 중…"
        case .approve, .approveSession, .openApp: "RemoteSudo에서 Face ID 확인 중…"
        }
    }

    private var loadingView: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            HStack(spacing: DesignTokens.Spacing.sm) {
                shieldGlyph(systemName: "lock.shield.fill", tone: .success)
                VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                    Text(model.fallbackTitle)
                        .font(DesignTokens.Typography.headline)
                        .foregroundStyle(DesignTokens.Colors.textPrimary)
                    Text(model.fallbackBody)
                        .font(DesignTokens.Typography.footnote)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .lineLimit(2)
                }
            }

            HStack(spacing: DesignTokens.Spacing.sm) {
                ProgressView()
                    .tint(DesignTokens.Colors.accent)
                Text("보안 승인 세부 정보를 불러오는 중…")
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
            .padding(DesignTokens.Spacing.sm)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                DesignTokens.Colors.surface,
                in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                    .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
            )
        }
    }

    private func statusPlate<Actions: View>(
        icon: String,
        tone: RemoteSudoStatusTone,
        badge: String,
        title: String,
        detail: String,
        @ViewBuilder actions: () -> Actions
    ) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            HStack(alignment: .center, spacing: DesignTokens.Spacing.sm) {
                shieldGlyph(systemName: icon, tone: tone)
                VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                    RemoteSudoStatusPill(badge, systemImage: icon, tone: tone)
                    Text(title)
                        .font(DesignTokens.Typography.headline)
                        .foregroundStyle(DesignTokens.Colors.textPrimary)
                }
            }
            Text(detail)
                .font(DesignTokens.Typography.subheadline)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            actions()
        }
        .padding(DesignTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            DesignTokens.Colors.surface,
            in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
        )
    }

    private func shieldGlyph(systemName: String, tone: RemoteSudoStatusTone) -> some View {
        Image(systemName: systemName)
            .font(DesignTokens.Typography.headline)
            .foregroundStyle(tone.foregroundColor)
            .padding(DesignTokens.Spacing.sm)
            .background(
                DesignTokens.Colors.surfaceElevated,
                in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                    .strokeBorder(tone.borderColor.opacity(0.7), lineWidth: DesignTokens.Border.width)
            )
    }

    private func approvalCard(item: InboxItem, busyMessage: String?) -> some View {
        let presentation = item.presentation
        let request = item.envelope.request
        let headerTone: RemoteSudoStatusTone = request.isPermanentLease
            ? .danger
            : (request.requiresHighAssuranceApproval ? .warning : .success)

        return TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = max(0, request.expiresAt.timeIntervalSince(context.date))
            let total = max(1, request.expiresAt.timeIntervalSince(request.createdAt))
            let ratio = min(max(remaining / total, 0), 1)
            let timerTone: RemoteSudoStatusTone = remaining <= 5
                ? .danger
                : (remaining <= 15 ? .warning : .success)

            VStack(alignment: .leading, spacing: DesignTokens.Spacing.rowGap) {
                HStack(alignment: .center, spacing: DesignTokens.Spacing.sm) {
                    shieldGlyph(systemName: presentation.systemImage, tone: headerTone)
                    VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                        Text(presentation.actionTitle)
                            .font(DesignTokens.Typography.headline)
                            .foregroundStyle(DesignTokens.Colors.textPrimary)
                            .lineLimit(2)
                        Text("RemoteSudo 보안 승인")
                            .font(DesignTokens.Typography.caption2)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                    }
                    Spacer(minLength: DesignTokens.Spacing.xs)
                    RemoteSudoStatusPill(
                        remaining > 0 ? "\(Int(ceil(remaining)))초" : "만료됨",
                        systemImage: "timer",
                        tone: timerTone
                    )
                }

                if request.isPermanentLease || request.requiresHighAssuranceApproval || model.fidoPasskeyAvailable {
                    HStack(spacing: DesignTokens.Spacing.xs) {
                        if request.isPermanentLease {
                            RemoteSudoStatusPill("영구 리스", systemImage: "infinity", tone: .danger)
                        } else if request.requiresHighAssuranceApproval {
                            RemoteSudoStatusPill("엄격 검증", systemImage: "exclamationmark.shield.fill", tone: .warning)
                        }
                        if model.fidoPasskeyAvailable {
                            RemoteSudoStatusPill("FIDO 패스키", systemImage: "person.badge.key.fill", tone: .success)
                        }
                    }
                }

                VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
                    if !presentation.targetSummary.isEmpty {
                        Text(presentation.targetSummary)
                            .font(DesignTokens.Typography.subheadline.weight(.semibold))
                            .foregroundStyle(DesignTokens.Colors.textPrimary)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                        metaRow("요청 기기", presentation.requesterLabel, monospaced: false)
                        if let caller = request.callerProcess, !caller.isEmpty {
                            metaRow("요청 앱", caller, monospaced: true)
                        }
                        if let directory = request.workingDirectory, !directory.isEmpty {
                            metaRow("작업 경로", directory, monospaced: true)
                        }
                    }

                    ProgressView(value: ratio)
                        .tint(timerTone.foregroundColor)
                        .accessibilityLabel("남은 승인 시간")
                }
                .padding(DesignTokens.Spacing.md)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    DesignTokens.Colors.surface,
                    in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                        .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
                )

                if let block = model.blockReason(for: item) {
                    Label(block, systemImage: "lock.fill")
                        .font(DesignTokens.Typography.footnote)
                        .foregroundStyle(DesignTokens.Colors.warning)
                }

                if let error = model.inlineError {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .font(DesignTokens.Typography.footnote)
                        .foregroundStyle(DesignTokens.Colors.danger)
                }

                if let busyMessage {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        ProgressView()
                            .tint(DesignTokens.Colors.accent)
                        Text(busyMessage)
                            .font(DesignTokens.Typography.footnote.weight(.medium))
                            .foregroundStyle(DesignTokens.Colors.textPrimary)
                    }
                    .padding(DesignTokens.Spacing.sm)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        DesignTokens.Colors.surfaceElevated,
                        in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                    )
                } else {
                    actionButtons(for: item)
                }
            }
        }
    }

    @ViewBuilder
    private func actionButtons(for item: InboxItem) -> some View {
        let actions = model.availableActions(for: item)
        VStack(spacing: DesignTokens.Spacing.sm) {
            if actions.contains(.approve) {
                Button {
                    model.triggerAction(.approve)
                } label: {
                    Label(PushApprovalActionID.approve.title, systemImage: PushApprovalActionID.approve.systemImage)
                        .font(DesignTokens.Typography.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(DesignTokens.Colors.accent)
                .controlSize(.regular)
            }

            if actions.contains(.approveFIDO) {
                Button {
                    model.triggerAction(.approveFIDO)
                } label: {
                    Label(PushApprovalActionID.approveFIDO.title, systemImage: PushApprovalActionID.approveFIDO.systemImage)
                        .font(DesignTokens.Typography.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .tint(DesignTokens.Colors.accent)
                .controlSize(.regular)
            }

            HStack(spacing: DesignTokens.Spacing.sm) {
                if actions.contains(.approveSession) {
                    Button {
                        model.triggerAction(.approveSession)
                    } label: {
                        Label(
                            PushApprovalActionID.approveSession.title,
                            systemImage: PushApprovalActionID.approveSession.systemImage
                        )
                        .font(DesignTokens.Typography.footnote.weight(.medium))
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
                        .font(DesignTokens.Typography.footnote.weight(.medium))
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
                            .font(DesignTokens.Typography.footnote.weight(.medium))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .tint(DesignTokens.Colors.danger)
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

    private func metaRow(_ label: String, _ value: String, monospaced: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DesignTokens.Spacing.sm) {
            Text(label)
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Spacer(minLength: DesignTokens.Spacing.sm)
            Text(value)
                .font(monospaced ? DesignTokens.Typography.captionMono : DesignTokens.Typography.caption)
                .foregroundStyle(DesignTokens.Colors.textPrimary)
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
        view.backgroundColor = UIColor(DesignTokens.Colors.canvas)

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
                    nceLog.notice("NCE handoff opened=\(opened, privacy: .public)")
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
        let clampedHeight = min(max(target.height, 140), 460)
        if abs(preferredContentSize.height - clampedHeight) > 1 {
            preferredContentSize = CGSize(width: width, height: clampedHeight)
        }
    }
}

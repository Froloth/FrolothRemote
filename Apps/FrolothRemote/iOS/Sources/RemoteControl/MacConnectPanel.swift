import KcSecretDesign
import KcSecretProtocol
import SwiftUI

/// `+ Mac 연결`: QR scan, invite link paste, and 6-digit SAS confirmation.
/// Presented as a `.sheet` on compact width and an anchored `.popover` on regular width.
struct MacConnectPanel: View {
    @Bindable var model: KCSecretIOSAppModel
    let startsWithScanner: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var showingScanner = false
    @State private var showingHelp = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                    if let invite = model.parsedInvite, let sas = model.pairingSASCode {
                        sasCard(invite: invite, sas: sas)
                    } else {
                        entryCard
                        iCloudCard
                    }

                    // Errors stay inside the panel and keep the typed link so the user can retry.
                    if let error = model.pairingErrorMessage {
                        StatusBannerView(kind: .error, text: error)
                    }
                }
                .padding(DesignTokens.Spacing.lg)
            }
            .frolothCanvas()
            .navigationTitle("Mac 연결")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("닫기") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .primaryAction) {
                    Button { showingHelp = true } label: {
                        Label("연결 도움말", systemImage: "questionmark.circle")
                    }
                }
            }
            .sheet(isPresented: $showingScanner) {
                QRCodeScannerSheet(
                    onScanned: { model.applyPairingLink($0) },
                    onPasteFromClipboard: { model.pastePairingLinkFromClipboard() }
                )
            }
            .sheet(isPresented: $showingHelp) { IOSPairingHelpSheetView() }
            .onAppear {
                if startsWithScanner, model.parsedInvite == nil { showingScanner = true }
            }
        }
    }

    // MARK: Entry

    private var entryCard: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            FrolothSectionHeader(title: "QR · 초대 링크")

            Button { showingScanner = true } label: {
                FrolothActionLabel("QR 코드 스캔", systemImage: "qrcode.viewfinder")
            }
            .frolothPrimaryAction()
            .disabled(model.isConfirmingPairing)

            Button(action: model.pastePairingLinkFromClipboard) {
                FrolothActionLabel("클립보드 붙여넣기", systemImage: "doc.on.clipboard")
            }
            .frolothSecondaryAction()
            .disabled(model.isConfirmingPairing)

            TextField("Mac 초대 링크", text: $model.pairingLinkInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(DesignTokens.Typography.callout)
                .padding(DesignTokens.Spacing.sm)
                .frame(minHeight: IOSLayout.minTapTarget)
                .background(
                    DesignTokens.Colors.surfaceElevated,
                    in: RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous)
                        .strokeBorder(DesignTokens.Colors.border, lineWidth: IOSLayout.cardBorderWidth)
                )
                .submitLabel(.go)
                .onSubmit { model.applyPairingLink(model.pairingLinkInput) }
                .disabled(model.isConfirmingPairing)

            Button("6자리 코드 확인") { model.applyPairingLink(model.pairingLinkInput) }
                .frolothSecondaryAction()
                .disabled(model.pairingLinkInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                          || model.isConfirmingPairing)

            Button(action: model.copyPublicKey) {
                Label("공개 키 복사", systemImage: "key.horizontal")
                    .frame(minHeight: IOSLayout.minTapTarget)
            }
            .buttonStyle(.borderless)
            .font(DesignTokens.Typography.footnote.weight(.semibold))
        }
        .frolothCard()
    }

    private var iCloudCard: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            FrolothSectionHeader(title: "iCloud 자동 연결")
            Text("같은 Apple 계정으로 로그인한 Mac은 동기화 후 내 Mac에 자동으로 추가됩니다.")
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Button {
                Task { await model.sync(.userInitiated) }
            } label: {
                if model.core.sync.phase == .syncing {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        ProgressView()
                        Text("동기화 중…")
                    }
                    .frame(maxWidth: .infinity, minHeight: IOSLayout.minTapTarget)
                } else {
                    FrolothActionLabel("지금 동기화", systemImage: "arrow.clockwise.icloud")
                }
            }
            .frolothSecondaryAction()
            .disabled(!model.cloudKitSyncEnabled || model.core.sync.phase == .syncing)
        }
        .frolothCard()
    }

    // MARK: SAS

    private func sasCard(invite: PairingInvitePayload, sas: String) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            FrolothSectionHeader(title: "코드 대조")
            LabeledContent("대상 Mac", value: invite.hostDisplayName)
                .font(DesignTokens.Typography.callout)
            if let endpoint = invite.remoteEndpoint, let host = endpoint.preferredHost {
                LabeledContent("화면 공유 주소") {
                    Text("\(host):\(endpoint.rfbPort)")
                        .font(DesignTokens.Typography.captionMono)
                }
                .font(DesignTokens.Typography.callout)
            }

            Text("Mac 화면에 표시된 6자리 코드와 같은지 확인하세요.")
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textSecondary)

            Text(sas)
                .font(DesignTokens.Typography.display.weight(.bold).monospaced())
                .monospacedDigit()
                .foregroundStyle(DesignTokens.Colors.textPrimary)
                .frame(maxWidth: .infinity)
                .accessibilityLabel("확인 코드 \(sas.map(String.init).joined(separator: " "))")

            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = invite.remainingSeconds(asOf: context.date)
                Label {
                    Text(remaining > 0
                         ? "\(remaining / 60):\(String(format: "%02d", remaining % 60)) 후 만료"
                         : "만료됨 · Mac에서 초대를 다시 만드세요")
                        .monospacedDigit()
                } icon: {
                    Image(systemName: remaining > 0 ? "clock" : "clock.badge.exclamationmark")
                }
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(remaining > 0 ? DesignTokens.Colors.textSecondary : DesignTokens.Colors.danger)
            }

            Button {
                Task { await model.confirmPairing() }
            } label: {
                if model.isConfirmingPairing {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        ProgressView()
                        Text("본인 인증 중…")
                    }
                    .frame(maxWidth: .infinity, minHeight: IOSLayout.minTapTarget)
                } else {
                    FrolothActionLabel("코드 일치 · 확인", systemImage: "checkmark.shield")
                }
            }
            .frolothPrimaryAction()
            .disabled(model.isConfirmingPairing)

            Button(role: .cancel, action: model.clearPairingDraft) {
                FrolothActionLabel("취소", systemImage: "xmark")
            }
            .frolothSecondaryAction()
            .disabled(model.isConfirmingPairing)
        }
        .frolothCard(elevated: true, emphasized: true)
    }
}

import KcSecretAppCore
import KcSecretDesign
import KcSecretDomain
import KcSecretMacRuntime
import SwiftUI

// MARK: - Tab 0: 보관함 (Master-Detail + Focused Composer)

private enum VaultDetailMode: Equatable {
    case viewing(UUID)
    case creating
    case editing(UUID)
}

struct VaultWorkspaceTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var mode: VaultDetailMode?
    @State private var composerSeed: Int = 0
    @State private var pendingDeleteRecord: SecretRecordMetadata?
    @State private var revealedRecordID: UUID?
    @State private var revealedPlaintext: String?
    @State private var isRevealing: Bool = false

    private var vault: VaultSession { model.core.vault }

    private var selectedRecord: SecretRecordMetadata? {
        switch mode {
        case .viewing(let id), .editing(let id):
            return vault.records.first { $0.id == id }
        case .creating, .none:
            return nil
        }
    }

    var body: some View {
        content
            // Modifiers live on the tab itself (not inside the unlocked branch) so a pending "+ 새 항목"
            // intent is consumed exactly when the tab is mounted *and* unlocked.
            .onAppear {
                initializeModeIfNeeded()
                consumePendingNewComposerIfPossible()
            }
            .onChange(of: model.isUnlocked) { _, unlocked in
                if unlocked {
                    initializeModeIfNeeded()
                    consumePendingNewComposerIfPossible()
                } else {
                    clearRevealedSecret()
                    mode = nil
                }
            }
            .onChange(of: model.pendingOpenNewComposer) { _, pending in
                if pending { consumePendingNewComposerIfPossible() }
            }
            .onChange(of: vault.loadState) { _, _ in
                initializeModeIfNeeded()
                consumePendingNewComposerIfPossible()
            }
            .alert(
                "'\(pendingDeleteRecord?.title ?? "")' 항목을 영구 삭제할까요?",
                isPresented: Binding(
                    get: { pendingDeleteRecord != nil },
                    set: { if !$0 { pendingDeleteRecord = nil } }
                )
            ) {
                Button("영구 삭제", role: .destructive) {
                    if let record = pendingDeleteRecord {
                        deleteConfirmed(record)
                    }
                    pendingDeleteRecord = nil
                }
                Button("취소", role: .cancel) {
                    pendingDeleteRecord = nil
                }
            } message: {
                if let record = pendingDeleteRecord {
                    Text(deleteMessage(for: record))
                }
            }
    }

    @ViewBuilder
    private var content: some View {
        if !model.isUnlocked {
            lockedVaultPane
        } else if case .failed(let message) = vault.loadState {
            loadFailedPane(message)
        } else {
            HSplitView {
                sidebarPane
                    .frame(minWidth: 270, idealWidth: 300, maxWidth: 360)

                rightPane
                    .frame(minWidth: 460, maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    // MARK: Mode management

    /// Picks the first record, or opens the composer for an empty vault — only after a *successful* load.
    private func initializeModeIfNeeded() {
        guard model.isUnlocked, mode == nil, vault.loadState == .loaded else { return }
        if let first = vault.records.first {
            mode = .viewing(first.id)
        } else {
            mode = .creating
        }
    }

    private func consumePendingNewComposerIfPossible() {
        guard model.isUnlocked, vault.loadState == .loaded, model.pendingOpenNewComposer else { return }
        model.pendingOpenNewComposer = false
        openComposer()
    }

    private func openComposer() {
        clearRevealedSecret()
        composerSeed &+= 1
        mode = .creating
    }

    private func deleteConfirmed(_ record: SecretRecordMetadata) {
        let deletedID = record.id
        clearRevealedSecret()
        model.deleteRecord(record)
        switch mode {
        case .viewing(deletedID), .editing(deletedID):
            mode = vault.records.first.map { .viewing($0.id) } ?? .creating
        default:
            break
        }
    }

    private func deleteMessage(for record: SecretRecordMetadata) -> String {
        var lines: [String] = [VaultItemKind.infer(from: record).title]
        if let envKey = record.envKey, !envKey.isEmpty { lines.append("환경변수 키: \(envKey)") }
        if let domain = record.domain, !domain.isEmpty {
            lines.append("웹사이트: \(domain)\(record.username.map { " · \($0)" } ?? "")")
        }
        lines.append("항목 ID: \(record.id.uuidString.prefix(8))…")
        lines.append("수정: \(record.updatedAt.formatted(date: .abbreviated, time: .shortened))")
        let consequence = model.cloudKitSyncEnabled
            ? "삭제 내용은 CloudKit 자동 동기화로 다른 기기에서도 제거되며 복구할 수 없습니다."
            : "이 Mac에서 영구적으로 삭제되며 복구할 수 없습니다."
        return lines.joined(separator: "\n") + "\n\n" + consequence
    }

    // MARK: Panes

    private var lockedVaultPane: some View {
        let canUseRemote = model.cloudKitSyncEnabled && !model.pairedDevices.isEmpty
        return VStack(spacing: 16) {
            Spacer()
            ZStack {
                Circle()
                    .fill(DesignTokens.Colors.accent.opacity(0.12))
                    .scaledSquare(76, relativeTo: .largeTitle)
                Image(systemName: canUseRemote ? "faceid" : "lock.fill")
                    .font(DesignTokens.Typography.display.weight(.medium))
                    .foregroundStyle(DesignTokens.Colors.accent)
            }

            VStack(spacing: 6) {
                Text("보관함이 잠겨 있습니다")
                    .font(.title2.bold())
                Text(
                    canUseRemote
                        ? "암호화된 항목 \(model.protectedItemCount)개가 보호 중입니다.\nMac 암호 없이 iPhone Face ID로 바로 열 수 있습니다."
                        : "암호화된 항목 \(model.protectedItemCount)개가 보호 중입니다.\n잠금을 해제해 조회·추가하세요."
                )
                .font(.callout)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)
            }

            HStack(spacing: 10) {
                if canUseRemote {
                    if model.isWaitingForRemoteUnlock {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("iPhone Face ID 승인 대기 중…")
                            Button("취소") { model.cancelRemoteUnlock() }
                                .buttonStyle(.bordered)
                        }
                    } else {
                        Button {
                            model.unlockWithRemoteIOS()
                        } label: {
                            Label("iPhone Face ID로 잠금 해제", systemImage: "faceid")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .disabled(model.isUnlocking)
                    }

                    Button("Mac으로 잠금 해제") {
                        model.unlock()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(model.isUnlocking)
                } else {
                    Button {
                        model.unlock()
                    } label: {
                        Label("보관함 잠금 해제", systemImage: "lock.open.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(model.isUnlocking)
                }
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    /// A read failure is not an empty vault: no empty state, no auto-opened composer.
    private func loadFailedPane(_ message: String) -> some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "exclamationmark.triangle.fill")
                .font(DesignTokens.Typography.display)
                .foregroundStyle(DesignTokens.Colors.warning)
            Text("보관함을 읽지 못했습니다")
                .font(.title3.bold())
            Text(message)
                .font(.callout)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)
                .textSelection(.enabled)
            Button {
                vault.reload()
            } label: {
                Label("다시 시도", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.borderedProminent)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    private var selectionBinding: Binding<UUID?> {
        Binding(
            get: { selectedRecord?.id },
            set: { newID in
                guard let newID else { return }
                if selectedRecord?.id != newID { clearRevealedSecret() }
                mode = .viewing(newID)
            }
        )
    }

    private var sidebarPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .font(.caption)
                    TextField("이름, 키, 도메인, 태그 검색", text: Bindable(vault).query.text)
                        .textFieldStyle(.plain)
                    if !vault.query.text.isEmpty {
                        Button {
                            vault.query.text = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(DesignTokens.Colors.textSecondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("검색어 지우기")
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.75)
                )

                Button {
                    openComposer()
                } label: {
                    Label("새 항목", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.regular)
                .keyboardShortcut("n", modifiers: .command)
                .help("새 보안 항목 추가 (⌘N)")
            }

            kindFilterBar

            if vault.records.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "tray")
                        .font(DesignTokens.Typography.display)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                    Text("저장된 항목이 없습니다")
                        .font(.headline)
                    Text("통관부호, 복구 코드, API 키, 웹사이트 로그인을 안전하게 저장해 보세요.")
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .multilineTextAlignment(.center)
                    Button {
                        openComposer()
                    } label: {
                        Label("첫 항목 추가하기", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 12)
            } else if vault.visibleRecords.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "line.3.horizontal.decrease.circle")
                        .font(DesignTokens.Typography.title)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                    Text("조건에 맞는 항목이 없습니다")
                        .font(.headline)
                    Button("검색·필터 초기화") {
                        vault.query = VaultRecordQuery()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                // `List(selection:)` gives arrow-key navigation and the system selection trait for free.
                List(selection: selectionBinding) {
                    ForEach(vault.visibleRecords, id: \.id) { record in
                        VaultSidebarRow(
                            record: record,
                            isSelected: selectedRecord?.id == record.id,
                            isRecentlyCopied: model.recentlyCopiedRecordID == record.id,
                            onCopy: { model.copySecret(record) }
                        )
                        .tag(record.id)
                    }
                }
                .listStyle(.sidebar)
                .scrollContentBackground(.hidden)
            }
        }
        .padding(14)
        .background(Color(nsColor: .underPageBackgroundColor).opacity(0.45))
    }

    private var kindFilterBar: some View {
        let selected = vault.query.kind
        let options: [VaultItemKind?] = [nil] + VaultItemKind.allCases.map { Optional($0) }
        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(options, id: \.self) { option in
                    let isSelected = selected == option
                    Button {
                        vault.query.kind = option
                    } label: {
                        HStack(spacing: 4) {
                            if isSelected {
                                Image(systemName: "checkmark")
                                    .font(.caption2.bold())
                            }
                            Text(option?.title ?? "전체")
                                .font(.caption.weight(isSelected ? .semibold : .regular))
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            isSelected ? DesignTokens.Colors.accent.opacity(0.18) : Color(nsColor: .controlBackgroundColor),
                            in: Capsule()
                        )
                        .overlay(
                            Capsule()
                                .strokeBorder(
                                    isSelected ? Color.accentColor : Color(nsColor: .separatorColor),
                                    lineWidth: isSelected ? 1.2 : 0.75
                                )
                        )
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
        }
    }

    @ViewBuilder
    private var rightPane: some View {
        switch mode {
        case .creating:
            VaultItemComposerView(
                model: model,
                editingRecord: nil,
                onCancel: {
                    if let first = vault.records.first {
                        mode = .viewing(first.id)
                    }
                },
                onSaved: { saved in
                    clearRevealedSecret()
                    mode = .viewing(saved.id)
                }
            )
            .id("composer-new-\(composerSeed)")

        case .editing(let id):
            if let record = vault.records.first(where: { $0.id == id }) {
                VaultItemComposerView(
                    model: model,
                    editingRecord: record,
                    onCancel: {
                        mode = .viewing(record.id)
                    },
                    onSaved: { saved in
                        clearRevealedSecret()
                        mode = .viewing(saved.id)
                    }
                )
                .id("composer-edit-\(record.id.uuidString)")
            } else {
                emptySelectionPlaceholder
            }

        case .viewing(let id):
            if let record = vault.records.first(where: { $0.id == id }) {
                VaultItemDetailView(
                    model: model,
                    record: record,
                    revealedPlaintext: revealedRecordID == record.id ? revealedPlaintext : nil,
                    isRevealing: isRevealing,
                    onToggleReveal: { toggleReveal(for: record) },
                    onCopy: { model.copySecret(record) },
                    onEdit: {
                        clearRevealedSecret()
                        mode = .editing(record.id)
                    },
                    onDelete: { pendingDeleteRecord = record }
                )
            } else {
                emptySelectionPlaceholder
            }

        case .none:
            emptySelectionPlaceholder
        }
    }

    private func toggleReveal(for record: SecretRecordMetadata) {
        if revealedRecordID == record.id && revealedPlaintext != nil {
            clearRevealedSecret()
            return
        }
        isRevealing = true
        let recordID = record.id
        Task {
            let plaintext = await model.revealSecret(for: record)
            isRevealing = false
            // Ignore a late answer if the user locked or selected another item meanwhile.
            guard let plaintext, model.isUnlocked, mode == .viewing(recordID) else { return }
            revealedRecordID = recordID
            revealedPlaintext = plaintext
        }
    }

    private var emptySelectionPlaceholder: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "key.viewfinder")
                .font(DesignTokens.Typography.display)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Text("항목을 선택하거나 새로 추가하세요")
                .font(.headline)
            Button {
                openComposer()
            } label: {
                Label("새 보안 항목 추가", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func clearRevealedSecret() {
        revealedRecordID = nil
        revealedPlaintext = nil
        isRevealing = false
    }
}

private struct VaultSidebarRow: View {
    let record: SecretRecordMetadata
    let isSelected: Bool
    let isRecentlyCopied: Bool
    let onCopy: () -> Void

    private var kind: VaultItemKind { VaultItemKind.infer(from: record) }

    var body: some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(kind.tint.opacity(isSelected ? 0.22 : 0.12))
                    .scaledSquare(34, relativeTo: .body)
                Image(systemName: kind.systemImage)
                    .font(DesignTokens.Typography.callout.weight(.semibold))
                    .foregroundStyle(kind.tint)
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(record.title)
                        .font(.callout.weight(.semibold))
                        .lineLimit(1)
                    if record.policy.effectiveAuthLevel == .strict {
                        Text("엄격")
                            .font(DesignTokens.Typography.caption2.weight(.semibold))
                            .padding(.horizontal, DesignTokens.Spacing.xs)
                            .padding(.vertical, 1)
                            .background(DesignTokens.Colors.warning.opacity(0.16), in: Capsule())
                            .foregroundStyle(DesignTokens.Colors.warning)
                    }
                    if record.policy.oneTime {
                        Text("1회용")
                            .font(DesignTokens.Typography.caption2.weight(.semibold))
                            .padding(.horizontal, DesignTokens.Spacing.xs)
                            .padding(.vertical, 1)
                            .background(DesignTokens.Colors.danger.opacity(0.14), in: Capsule())
                            .foregroundStyle(DesignTokens.Colors.danger)
                    }
                }

                Text(subtitleText)
                    .font(.caption2.monospaced())
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 4)

            if isSelected {
                // Non-color selection cue; the selection trait itself is announced by `List`.
                Image(systemName: "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(DesignTokens.Colors.accent)
                    .accessibilityHidden(true)
            }

            Button {
                onCopy()
            } label: {
                Image(systemName: isRecentlyCopied ? "checkmark" : "doc.on.doc")
                    .font(.caption)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .accessibilityLabel("\(record.title) 값 복사")
            .help("복사 (30초 후 자동 삭제)")
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private var subtitleText: String {
        if let domain = record.domain, !domain.isEmpty {
            return record.username.map { "\(domain) · \($0)" } ?? domain
        }
        if let envKey = record.envKey, !envKey.isEmpty, envKey != record.title {
            return "\(envKey) · \(record.maskedPreview)"
        }
        return record.maskedPreview
    }
}

private struct VaultItemDetailView: View {
    @ObservedObject var model: KCSecretMacAppModel
    let record: SecretRecordMetadata
    let revealedPlaintext: String?
    let isRevealing: Bool
    let onToggleReveal: () -> Void
    let onCopy: () -> Void
    let onEdit: () -> Void
    let onDelete: () -> Void

    private var kind: VaultItemKind { VaultItemKind.infer(from: record) }
    private var isCopied: Bool { model.recentlyCopiedRecordID == record.id }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                encryptedValueCard
                metadataCard
                recentActivityCard
            }
            .padding(20)
        }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(kind.tint.opacity(0.15))
                    .scaledSquare(46, relativeTo: .title2)
                Image(systemName: kind.systemImage)
                    .font(DesignTokens.Typography.title.weight(.semibold))
                    .foregroundStyle(kind.tint)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text(record.title)
                    .font(.title2.bold())
                    .textSelection(.enabled)
                HStack(spacing: 6) {
                    Label(kind.title, systemImage: kind.systemImage)
                        .font(.caption.weight(.medium))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(kind.tint.opacity(0.12), in: Capsule())
                        .foregroundStyle(kind.tint)

                    Label(
                        record.policy.effectiveAuthLevel == .strict ? "엄격 · 매번 인증" : "기본 · 5분 유지",
                        systemImage: record.policy.effectiveAuthLevel == .strict ? "lock.shield.fill" : "clock"
                    )
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(DesignTokens.Colors.surface, in: Capsule())
                    .foregroundStyle(DesignTokens.Colors.textSecondary)

                    if record.policy.oneTime {
                        Label("1회용", systemImage: "flame.fill")
                            .font(.caption.weight(.medium))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(DesignTokens.Colors.danger.opacity(0.12), in: Capsule())
                            .foregroundStyle(DesignTokens.Colors.danger)
                    }
                }
            }

            Spacer()

            HStack(spacing: 8) {
                Button {
                    onEdit()
                } label: {
                    Label("수정", systemImage: "pencil")
                }
                .buttonStyle(.bordered)

                Button(role: .destructive) {
                    onDelete()
                } label: {
                    Label("삭제", systemImage: "trash")
                }
                .buttonStyle(.bordered)
            }
        }
    }

    private var encryptedValueCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("암호화 저장된 값", systemImage: "lock.fill")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text("AES-GCM E2EE")
                    .font(.caption2.monospaced())
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }

            Group {
                if let revealedPlaintext {
                    Text(revealedPlaintext)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Text(record.maskedPreview.isEmpty ? "••••••••••••" : record.maskedPreview)
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(12)
            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.75)
            )

            HStack(spacing: 10) {
                Button {
                    onCopy()
                } label: {
                    Label(
                        isCopied ? "복사됨 · 30초 후 자동 삭제" : "값 복사 (30초 자동 삭제)",
                        systemImage: isCopied ? "checkmark" : "doc.on.doc"
                    )
                }
                .buttonStyle(.borderedProminent)

                Button {
                    onToggleReveal()
                } label: {
                    if isRevealing {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.small)
                            Text("불러오는 중…")
                        }
                    } else {
                        Label(
                            revealedPlaintext == nil ? "값 보기" : "숨기기",
                            systemImage: revealedPlaintext == nil ? "eye" : "eye.slash"
                        )
                    }
                }
                .buttonStyle(.bordered)
                .disabled(isRevealing)
            }
        }
        .padding(16)
        .background(DesignTokens.Colors.surface, in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
        )
    }

    private var metadataCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("세부 정보")
                .font(.subheadline.weight(.semibold))

            if let envKey = record.envKey, !envKey.isEmpty {
                detailRow(label: "환경변수 키", value: envKey, monospaced: true)
            }
            if let domain = record.domain, !domain.isEmpty {
                detailRow(label: "웹사이트", value: domain, monospaced: true)
            }
            if let username = record.username, !username.isEmpty {
                detailRow(label: "아이디 / 이메일", value: username, monospaced: false)
            }
            if !record.tags.isEmpty {
                detailRow(label: "태그", value: record.tags.joined(separator: ", "), monospaced: false)
            }
            if let notes = record.notes, !notes.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("메모 (검색용 메타데이터)")
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                    Text(notes)
                        .font(.callout)
                        .textSelection(.enabled)
                }
            }
            if let expiresAt = record.policy.expiresAt {
                detailRow(
                    label: "만료 시각",
                    value: expiresAt.formatted(date: .abbreviated, time: .shortened),
                    monospaced: false
                )
            }
            detailRow(
                label: "수정 시각",
                value: record.updatedAt.formatted(date: .abbreviated, time: .shortened),
                monospaced: false
            )
            detailRow(label: "크기", value: "\(record.byteCount) bytes", monospaced: true)
            detailRow(label: "항목 ID", value: String(record.id.uuidString.prefix(8)), monospaced: true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(DesignTokens.Colors.surface, in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
        )
    }

    /// Latest audit entries that mention this item's environment key or title (values are never logged).
    private var recentEntries: [AuditEntry] {
        let needles = [record.envKey, record.title].compactMap { $0 }.filter { !$0.isEmpty }
        return model.auditEntries
            .filter { entry in entry.keys.contains(where: { needles.contains($0) }) }
            .prefix(3)
            .map { $0 }
    }

    private var recentActivityCard: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.rowGap) {
            Label("최근 활동", systemImage: "clock.arrow.circlepath")
                .font(DesignTokens.Typography.subheadline.weight(.semibold))
                .foregroundStyle(DesignTokens.Colors.textPrimary)

            if recentEntries.isEmpty {
                Text("이 항목의 활동 기록이 없습니다.")
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            } else {
                ForEach(recentEntries) { entry in
                    HStack(alignment: .firstTextBaseline, spacing: DesignTokens.Spacing.sm) {
                        Text(AuditLogTab.actionLabel(entry.action))
                            .font(DesignTokens.Typography.callout)
                            .foregroundStyle(DesignTokens.Colors.textPrimary)
                            .lineLimit(1)
                        Spacer(minLength: DesignTokens.Spacing.sm)
                        Text(entry.timestamp.formatted(date: .abbreviated, time: .shortened))
                            .font(DesignTokens.Typography.caption2Mono)
                            .monospacedDigit()
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                            .lineLimit(1)
                    }
                }
            }
        }
        .padding(DesignTokens.Spacing.panelPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(DesignTokens.Colors.surface, in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
        )
    }

    private func detailRow(label: String, value: String, monospaced: Bool) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .font(.caption)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .frame(minWidth: 96, idealWidth: 110, maxWidth: 130, alignment: .leading)
            Text(value)
                .font(monospaced ? .callout.monospaced() : .callout)
                .textSelection(.enabled)
            Spacer()
        }
    }
}

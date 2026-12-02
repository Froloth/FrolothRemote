import AppKit
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import SwiftUI

private enum MacWindowSection: Int, CaseIterable, Identifiable {
    case vault = 0
    case activity = 1
    case devicesAndSettings = 2

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .vault: return "보관함"
        case .activity: return "활동 기록"
        case .devicesAndSettings: return "기기 및 설정"
        }
    }

    var systemImage: String {
        switch self {
        case .vault: return "key.fill"
        case .activity: return "list.bullet.rectangle"
        case .devicesAndSettings: return "iphone.and.arrow.forward"
        }
    }
}

private enum VaultItemKind: String, CaseIterable, Identifiable {
    case personal = "personal"
    case apiKey = "api_key"
    case webLogin = "web_login"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .personal: return "중요 정보"
        case .apiKey: return "API 키"
        case .webLogin: return "웹 로그인"
        }
    }

    var systemImage: String {
        switch self {
        case .personal: return "lock.doc.fill"
        case .apiKey: return "terminal.fill"
        case .webLogin: return "globe"
        }
    }

    var tint: Color {
        switch self {
        case .personal: return .indigo
        case .apiKey: return .teal
        case .webLogin: return .blue
        }
    }

    static func infer(from record: SecretRecordMetadata) -> VaultItemKind {
        if let domain = record.domain, !domain.isEmpty {
            return .webLogin
        }
        if let envKey = record.envKey, !envKey.isEmpty {
            return .apiKey
        }
        return .personal
    }
}

private enum VaultFilterKind: String, CaseIterable, Identifiable {
    case all = "all"
    case personal = "personal"
    case apiKey = "api_key"
    case webLogin = "web_login"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: return "전체"
        case .personal: return "중요 정보"
        case .apiKey: return "API 키"
        case .webLogin: return "웹 로그인"
        }
    }

    func matches(_ record: SecretRecordMetadata) -> Bool {
        switch self {
        case .all: return true
        case .personal: return VaultItemKind.infer(from: record) == .personal
        case .apiKey: return VaultItemKind.infer(from: record) == .apiKey
        case .webLogin: return VaultItemKind.infer(from: record) == .webLogin
        }
    }
}

struct VaultAndSettingsView: View {
    @ObservedObject var model: KCSecretMacAppModel

    private var activeSection: MacWindowSection {
        MacWindowSection(rawValue: model.selectedWindowTab) ?? .vault
    }

    var body: some View {
        VStack(spacing: 0) {
            topNavigationBar

            if let banner = model.statusBanner {
                MacStatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
            }

            Divider()
                .padding(.top, model.statusBanner == nil ? 0 : 10)

            Group {
                switch activeSection {
                case .vault:
                    VaultWorkspaceTab(model: model)
                case .activity:
                    AuditLogTab(model: model)
                case .devicesAndSettings:
                    DevicesAndSettingsTab(model: model)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            if model.selectedWindowTab > 2 {
                model.selectedWindowTab = 2
            }
            model.refresh()
        }
    }

    private var topNavigationBar: some View {
        HStack(spacing: 12) {
            HStack(spacing: 8) {
                if let icon = KCSecretMacBrandIcon.nsImage {
                    Image(nsImage: icon)
                        .resizable()
                        .frame(width: 24, height: 24)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
                Text("kc-secret")
                    .font(.headline)
            }

            Picker("화면 선택", selection: Binding(
                get: { activeSection },
                set: { model.selectedWindowTab = $0.rawValue }
            )) {
                ForEach(MacWindowSection.allCases) { section in
                    if section == .vault {
                        Text("\(section.title) (\(model.records.count))").tag(section)
                    } else {
                        Text(section.title).tag(section)
                    }
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 340)

            Spacer()

            connectionStatusPill

            Button {
                model.syncVaultNow()
            } label: {
                if model.isSyncingCloudKit {
                    HStack(spacing: 5) {
                        ProgressView()
                            .controlSize(.small)
                        Text("동기화 중")
                    }
                } else {
                    Label("동기화", systemImage: "arrow.triangle.2.circlepath")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.isSyncingCloudKit)
            .keyboardShortcut("r", modifiers: .command)
            .help("CloudKit E2EE 보관함 및 신뢰 기기 동기화 (⌘R)")

            if model.isUnlocked {
                Button {
                    model.lock()
                } label: {
                    Label("잠금", systemImage: "lock.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("보관함 즉시 잠금")
            } else if !model.pairedDevices.isEmpty {
                Button {
                    model.unlockWithRemoteIOS()
                } label: {
                    Label(
                        model.isWaitingForRemoteUnlock ? "iPhone 대기 중…" : "iPhone 잠금 해제",
                        systemImage: "faceid"
                    )
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(model.isWaitingForRemoteUnlock)
            } else {
                Button {
                    model.unlock()
                } label: {
                    Label("잠금 해제", systemImage: "lock.open.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private var connectionStatusPill: some View {
        let isReady = model.settings.cloudKitSyncEnabled && !model.pairedDevices.isEmpty
        HStack(spacing: 5) {
            Image(systemName: isReady ? "checkmark.icloud.fill" : "icloud.slash")
                .font(.caption)
                .foregroundStyle(isReady ? .green : .secondary)
            Text(isReady ? "기기 \(model.pairedDevices.count)대 연결" : "동기화 미연결")
                .font(.caption.weight(.medium))
                .foregroundStyle(isReady ? .primary : .secondary)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(
            (isReady ? Color.green.opacity(0.12) : Color.secondary.opacity(0.1)),
            in: Capsule()
        )
        .overlay(
            Capsule()
                .strokeBorder(isReady ? Color.green.opacity(0.28) : Color.secondary.opacity(0.2), lineWidth: 1)
        )
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Tab 0: 보관함 (Master-Detail + Focused Composer)

private enum VaultDetailMode: Equatable {
    case viewing(UUID)
    case creating
    case editing(UUID)
}

private struct VaultWorkspaceTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var selectedFilter: VaultFilterKind = .all
    @State private var mode: VaultDetailMode?
    @State private var pendingDeleteRecord: SecretRecordMetadata?
    @State private var revealedRecordID: UUID?
    @State private var revealedPlaintext: String?
    @State private var isRevealing: Bool = false

    private var visibleRecords: [SecretRecordMetadata] {
        model.filteredRecords.filter { selectedFilter.matches($0) }
    }

    private var selectedRecord: SecretRecordMetadata? {
        switch mode {
        case .viewing(let id), .editing(let id):
            return model.records.first { $0.id == id }
        case .creating, .none:
            return nil
        }
    }

    var body: some View {
        if !model.isUnlocked {
            lockedVaultPane
        } else {
            HSplitView {
                sidebarPane
                    .frame(minWidth: 270, idealWidth: 300, maxWidth: 360)

                rightPane
                    .frame(minWidth: 460, maxWidth: .infinity, maxHeight: .infinity)
            }
            .onAppear {
                if mode == nil {
                    if let first = model.records.first {
                        mode = .viewing(first.id)
                    } else {
                        mode = .creating
                    }
                }
            }
            .onChange(of: model.openNewSecretComposerTrigger) { _, _ in
                clearRevealedSecret()
                mode = .creating
            }
            .onChange(of: model.isUnlocked) { _, unlocked in
                if !unlocked {
                    clearRevealedSecret()
                }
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
                        let deletedID = record.id
                        clearRevealedSecret()
                        model.deleteRecord(record)
                        if case .viewing(deletedID) = mode {
                            mode = model.records.first.map { .viewing($0.id) } ?? .creating
                        } else if case .editing(deletedID) = mode {
                            mode = model.records.first.map { .viewing($0.id) } ?? .creating
                        }
                    }
                    pendingDeleteRecord = nil
                }
                Button("취소", role: .cancel) {
                    pendingDeleteRecord = nil
                }
            } message: {
                Text("삭제된 항목은 Mac과 동기화된 iCloud 보관함에서 영구적으로 제거되며 복구할 수 없습니다.")
            }
        }
    }

    private var lockedVaultPane: some View {
        VStack(spacing: 16) {
            Spacer()
            ZStack {
                Circle()
                    .fill(Color.accentColor.opacity(0.12))
                    .frame(width: 76, height: 76)
                Image(systemName: !model.pairedDevices.isEmpty ? "faceid" : "lock.fill")
                    .font(.system(size: 34, weight: .medium))
                    .foregroundStyle(Color.accentColor)
            }

            VStack(spacing: 6) {
                Text("보관함이 잠겨 있습니다")
                    .font(.title2.bold())
                Text(
                    !model.pairedDevices.isEmpty
                        ? "암호화된 항목 \(model.records.count)개가 보호 중입니다.\nMac 암호 없이 iPhone Face ID로 바로 열 수 있습니다."
                        : "암호화된 항목 \(model.records.count)개가 보호 중입니다.\n잠금을 해제해 조회·추가하세요."
                )
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)
            }

            HStack(spacing: 10) {
                if !model.pairedDevices.isEmpty {
                    Button {
                        model.unlockWithRemoteIOS()
                    } label: {
                        if model.isWaitingForRemoteUnlock {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                Text("iPhone Face ID 승인 대기 중…")
                            }
                        } else {
                            Label("iPhone Face ID로 잠금 해제", systemImage: "faceid")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(model.isWaitingForRemoteUnlock)

                    Button("Mac으로 잠금 해제") {
                        model.unlock()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                } else {
                    Button {
                        model.unlock()
                    } label: {
                        Label("보관함 잠금 해제", systemImage: "lock.open.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    private var sidebarPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                        .font(.caption)
                    TextField("이름, 키, 도메인, 태그 검색", text: $model.searchText)
                        .textFieldStyle(.plain)
                    if !model.searchText.isEmpty {
                        Button {
                            model.searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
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
                    clearRevealedSecret()
                    mode = .creating
                } label: {
                    Label("새 항목", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.regular)
                .keyboardShortcut("n", modifiers: .command)
                .help("새 보안 항목 추가 (⌘N)")
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(VaultFilterKind.allCases) { filter in
                        let isSelected = selectedFilter == filter
                        Button {
                            selectedFilter = filter
                        } label: {
                            HStack(spacing: 4) {
                                if isSelected {
                                    Image(systemName: "checkmark")
                                        .font(.caption2.bold())
                                }
                                Text(filter.title)
                                    .font(.caption.weight(isSelected ? .semibold : .regular))
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(
                                isSelected ? Color.accentColor.opacity(0.18) : Color(nsColor: .controlBackgroundColor),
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

            if model.records.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "tray")
                        .font(.system(size: 30))
                        .foregroundStyle(.secondary)
                    Text("저장된 항목이 없습니다")
                        .font(.headline)
                    Text("통관부호, 복구 코드, API 키, 웹사이트 로그인을 안전하게 저장해 보세요.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    Button {
                        mode = .creating
                    } label: {
                        Label("첫 항목 추가하기", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 12)
            } else if visibleRecords.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "line.3.horizontal.decrease.circle")
                        .font(.system(size: 28))
                        .foregroundStyle(.secondary)
                    Text("조건에 맞는 항목이 없습니다")
                        .font(.headline)
                    Button("검색·필터 초기화") {
                        model.searchText = ""
                        selectedFilter = .all
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(visibleRecords, id: \.id) { record in
                            let isSelected = selectedRecord?.id == record.id
                            VaultSidebarRow(
                                record: record,
                                isSelected: isSelected,
                                isRecentlyCopied: model.lastCopiedRecordID == record.id,
                                onSelect: {
                                    if selectedRecord?.id != record.id {
                                        clearRevealedSecret()
                                    }
                                    mode = .viewing(record.id)
                                },
                                onCopy: {
                                    model.copySecretWithAutoClear(record)
                                }
                            )
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .underPageBackgroundColor).opacity(0.45))
    }

    @ViewBuilder
    private var rightPane: some View {
        switch mode {
        case .creating:
            VaultItemComposerView(
                model: model,
                editingRecord: nil,
                initialSecretValue: "",
                onCancel: {
                    if let first = model.records.first {
                        mode = .viewing(first.id)
                    }
                },
                onSaved: { saved in
                    clearRevealedSecret()
                    mode = .viewing(saved.id)
                }
            )
            .id("composer-new-\(model.openNewSecretComposerTrigger)")

        case .editing(let id):
            if let record = model.records.first(where: { $0.id == id }) {
                VaultItemComposerView(
                    model: model,
                    editingRecord: record,
                    initialSecretValue: revealedRecordID == record.id ? (revealedPlaintext ?? "") : "",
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
            if let record = model.records.first(where: { $0.id == id }) {
                VaultItemDetailView(
                    model: model,
                    record: record,
                    revealedPlaintext: revealedRecordID == record.id ? revealedPlaintext : nil,
                    isRevealing: isRevealing,
                    onToggleReveal: {
                        if revealedRecordID == record.id && revealedPlaintext != nil {
                            clearRevealedSecret()
                        } else {
                            isRevealing = true
                            model.revealSecretValue(for: record) { plaintext in
                                isRevealing = false
                                if let plaintext {
                                    revealedRecordID = record.id
                                    revealedPlaintext = plaintext
                                }
                            }
                        }
                    },
                    onCopy: {
                        model.copySecretWithAutoClear(record)
                    },
                    onEdit: {
                        if revealedRecordID != record.id || revealedPlaintext == nil {
                            model.revealSecretValue(for: record) { plaintext in
                                revealedRecordID = record.id
                                revealedPlaintext = plaintext
                                mode = .editing(record.id)
                            }
                        } else {
                            mode = .editing(record.id)
                        }
                    },
                    onDelete: {
                        pendingDeleteRecord = record
                    }
                )
            } else {
                emptySelectionPlaceholder
            }

        case .none:
            emptySelectionPlaceholder
        }
    }

    private var emptySelectionPlaceholder: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "key.viewfinder")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text("항목을 선택하거나 새로 추가하세요")
                .font(.headline)
            Button {
                mode = .creating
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
    let onSelect: () -> Void
    let onCopy: () -> Void

    private var kind: VaultItemKind { VaultItemKind.infer(from: record) }

    var body: some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(kind.tint.opacity(isSelected ? 0.22 : 0.12))
                    .frame(width: 34, height: 34)
                Image(systemName: kind.systemImage)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(kind.tint)
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(record.title)
                        .font(.callout.weight(.semibold))
                        .lineLimit(1)
                    if record.policy.effectiveAuthLevel == .strict {
                        Text("엄격")
                            .font(.system(size: 10, weight: .semibold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.orange.opacity(0.16), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                    if record.policy.oneTime {
                        Text("1회용")
                            .font(.system(size: 10, weight: .semibold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.red.opacity(0.14), in: Capsule())
                            .foregroundStyle(.red)
                    }
                }

                Text(subtitleText)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 4)

            if isSelected {
                Image(systemName: "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(Color.accentColor)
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
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            isSelected ? Color.accentColor.opacity(0.12) : Color(nsColor: .controlBackgroundColor),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    isSelected ? Color.accentColor.opacity(0.65) : Color(nsColor: .separatorColor).opacity(0.6),
                    lineWidth: isSelected ? 1.5 : 0.75
                )
        )
        .contentShape(Rectangle())
        .onTapGesture(perform: onSelect)
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private var subtitleText: String {
        if let domain = record.domain, !domain.isEmpty {
            return record.username.map { "\(domain) · \($0)" } ?? domain
        }
        if let envKey = record.envKey, !envKey.isEmpty {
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
    private var isCopied: Bool { model.lastCopiedRecordID == record.id }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                // Header
                HStack(alignment: .top, spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(kind.tint.opacity(0.15))
                            .frame(width: 46, height: 46)
                        Image(systemName: kind.systemImage)
                            .font(.system(size: 20, weight: .semibold))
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
                            .background(Color.secondary.opacity(0.12), in: Capsule())
                            .foregroundStyle(.secondary)

                            if record.policy.oneTime {
                                Label("1회용", systemImage: "flame.fill")
                                    .font(.caption.weight(.medium))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Color.red.opacity(0.12), in: Capsule())
                                    .foregroundStyle(.red)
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

                // Encrypted Value Card
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Label("암호화 저장된 값", systemImage: "lock.fill")
                            .font(.subheadline.weight(.semibold))
                        Spacer()
                        Text("AES-GCM E2EE")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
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
                                .foregroundStyle(.secondary)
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
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(Color(nsColor: .separatorColor).opacity(0.75), lineWidth: 0.75)
                )

                // Metadata Card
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
                                .foregroundStyle(.secondary)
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
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(Color(nsColor: .separatorColor).opacity(0.75), lineWidth: 0.75)
                )
            }
            .padding(20)
        }
    }

    private func detailRow(label: String, value: String, monospaced: Bool) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 110, alignment: .leading)
            Text(value)
                .font(monospaced ? .callout.monospaced() : .callout)
                .textSelection(.enabled)
            Spacer()
        }
    }
}

private struct VaultItemComposerView: View {
    @ObservedObject var model: KCSecretMacAppModel
    let editingRecord: SecretRecordMetadata?
    let initialSecretValue: String
    let onCancel: () -> Void
    let onSaved: (SecretRecordMetadata) -> Void

    @State private var kind: VaultItemKind
    @State private var title: String
    @State private var envKey: String
    @State private var secretValue: String
    @State private var showSecretPlaintext: Bool = false
    @State private var isMultilineSecret: Bool = false
    @State private var domain: String
    @State private var username: String
    @State private var tags: String
    @State private var notes: String
    @State private var authLevel: SecretAuthLevel
    @State private var oneTime: Bool
    @State private var ttlMinutes: String
    @State private var showAdvancedOptions: Bool
    @FocusState private var focusedField: Field?

    private enum Field: Hashable {
        case title
        case secret
    }

    init(
        model: KCSecretMacAppModel,
        editingRecord: SecretRecordMetadata?,
        initialSecretValue: String,
        onCancel: @escaping () -> Void,
        onSaved: @escaping (SecretRecordMetadata) -> Void
    ) {
        self.model = model
        self.editingRecord = editingRecord
        self.initialSecretValue = initialSecretValue
        self.onCancel = onCancel
        self.onSaved = onSaved

        if let record = editingRecord {
            _kind = State(initialValue: VaultItemKind.infer(from: record))
            _title = State(initialValue: record.title)
            _envKey = State(initialValue: record.envKey ?? "")
            _secretValue = State(initialValue: initialSecretValue)
            _isMultilineSecret = State(initialValue: initialSecretValue.contains("\n"))
            _domain = State(initialValue: record.domain ?? "")
            _username = State(initialValue: record.username ?? "")
            _tags = State(initialValue: record.tags.joined(separator: ", "))
            _notes = State(initialValue: record.notes ?? "")
            _authLevel = State(initialValue: record.policy.authLevel)
            _oneTime = State(initialValue: record.policy.oneTime)
            _ttlMinutes = State(initialValue: "")
            let hasAdvanced = !record.tags.isEmpty || !(record.notes ?? "").isEmpty || record.policy.oneTime || record.policy.expiresAt != nil
            _showAdvancedOptions = State(initialValue: hasAdvanced)
        } else {
            _kind = State(initialValue: .personal)
            _title = State(initialValue: "")
            _envKey = State(initialValue: "")
            _secretValue = State(initialValue: "")
            _domain = State(initialValue: "")
            _username = State(initialValue: "")
            _tags = State(initialValue: "")
            _notes = State(initialValue: "")
            _authLevel = State(initialValue: .standard)
            _oneTime = State(initialValue: false)
            _ttlMinutes = State(initialValue: "")
            _showAdvancedOptions = State(initialValue: false)
        }
    }

    private var canSave: Bool {
        let hasName = !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !envKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return hasName && !secretValue.isEmpty
    }

    private var validationHint: String? {
        let hasName = !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !envKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if !hasName && secretValue.isEmpty {
            return "이름과 암호화 저장할 내용을 입력하세요."
        }
        if !hasName {
            return "항목 이름을 입력하세요."
        }
        if secretValue.isEmpty {
            return "암호화 저장할 내용을 입력하세요."
        }
        return nil
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Header + Kind Selector
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text(editingRecord == nil ? "새 보안 항목 추가" : "'\(editingRecord?.title ?? "")' 수정")
                                .font(.title2.bold())
                            Spacer()
                            Label("종단간 암호화", systemImage: "lock.shield.fill")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        Picker("항목 종류", selection: $kind) {
                            ForEach(VaultItemKind.allCases) { itemKind in
                                Label(itemKind.title, systemImage: itemKind.systemImage).tag(itemKind)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }

                    // Core Fields Card
                    VStack(alignment: .leading, spacing: 14) {
                        fieldBlock(label: "이름", required: true) {
                            TextField(titlePlaceholder, text: $title)
                                .textFieldStyle(.roundedBorder)
                                .focused($focusedField, equals: .title)
                        }

                        if kind == .apiKey {
                            fieldBlock(label: "환경변수 키 (CLI·에이전트용)", required: false) {
                                TextField("예: OPENAI_API_KEY", text: $envKey)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.body.monospaced())
                            }
                        }

                        if kind == .webLogin {
                            HStack(spacing: 12) {
                                fieldBlock(label: "웹사이트 도메인", required: false) {
                                    TextField("예: news.hada.io", text: $domain)
                                        .textFieldStyle(.roundedBorder)
                                }
                                fieldBlock(label: "아이디 / 이메일", required: false) {
                                    TextField("예: user@example.com", text: $username)
                                        .textFieldStyle(.roundedBorder)
                                }
                            }
                        }

                        // Encrypted Secret Value Input
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Text(valueFieldLabel)
                                    .font(.caption.weight(.semibold))
                                Text("필수 · E2EE 암호화")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Toggle("여러 줄", isOn: $isMultilineSecret)
                                    .toggleStyle(.checkbox)
                                    .font(.caption)
                                Button {
                                    showSecretPlaintext.toggle()
                                } label: {
                                    Label(
                                        showSecretPlaintext ? "숨기기" : "보기",
                                        systemImage: showSecretPlaintext ? "eye.slash" : "eye"
                                    )
                                    .font(.caption)
                                }
                                .buttonStyle(.borderless)
                            }

                            if isMultilineSecret {
                                TextEditor(text: $secretValue)
                                    .font(.system(.body, design: .monospaced))
                                    .frame(minHeight: 96, maxHeight: 160)
                                    .padding(6)
                                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 6)
                                            .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
                                    )
                                    .focused($focusedField, equals: .secret)
                            } else if showSecretPlaintext {
                                TextField(valuePlaceholder, text: $secretValue)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.body.monospaced())
                                    .focused($focusedField, equals: .secret)
                            } else {
                                SecureField(valuePlaceholder, text: $secretValue)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.body.monospaced())
                                    .focused($focusedField, equals: .secret)
                            }
                        }

                        // Auth Policy
                        VStack(alignment: .leading, spacing: 6) {
                            Text("승인 정책")
                                .font(.caption.weight(.semibold))
                            Picker("승인 정책", selection: $authLevel) {
                                Text("기본 · 5분 유지").tag(SecretAuthLevel.standard)
                                Text("엄격 · 매번 iPhone Face ID 인증").tag(SecretAuthLevel.strict)
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                        }
                    }
                    .padding(16)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(Color(nsColor: .separatorColor).opacity(0.75), lineWidth: 0.75)
                    )

                    // Collapsible Additional Options
                    DisclosureGroup("추가 옵션 (태그 · 메모 · 일회용 · 만료)", isExpanded: $showAdvancedOptions) {
                        VStack(alignment: .leading, spacing: 12) {
                            if kind != .apiKey {
                                fieldBlock(label: "환경변수 키 (선택 · CLI에서도 사용 시)", required: false) {
                                    TextField("예: CUSTOMS_CODE", text: $envKey)
                                        .textFieldStyle(.roundedBorder)
                                        .font(.body.monospaced())
                                }
                            }
                            fieldBlock(label: "태그 (쉼표로 구분)", required: false) {
                                TextField("예: 개인, 금융, 세관", text: $tags)
                                    .textFieldStyle(.roundedBorder)
                            }
                            fieldBlock(label: "메모 (검색용 · 민감 정보는 위 암호화 칸에 입력)", required: false) {
                                TextField("간단한 설명이나 용도", text: $notes)
                                    .textFieldStyle(.roundedBorder)
                            }
                            HStack(spacing: 16) {
                                Toggle("일회용 (첫 사용 후 자동 삭제)", isOn: $oneTime)
                                Spacer()
                                HStack(spacing: 6) {
                                    Text("유효 시간(분)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    TextField("없음", text: $ttlMinutes)
                                        .textFieldStyle(.roundedBorder)
                                        .frame(width: 72)
                                }
                            }
                        }
                        .padding(.top, 10)
                    }
                    .padding(14)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(Color(nsColor: .separatorColor).opacity(0.75), lineWidth: 0.75)
                    )
                }
                .padding(20)
            }

            // Pinned Bottom Action Bar (Always Visible)
            Divider()
            HStack(spacing: 12) {
                Button("취소") {
                    secretValue = ""
                    onCancel()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)

                if let hint = validationHint {
                    Text(hint)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if model.settings.cloudKitSyncEnabled {
                    Label("저장 시 iCloud 자동 동기화", systemImage: "icloud")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Button {
                    save()
                } label: {
                    Label(
                        editingRecord == nil ? "보관함에 저장" : "변경 사항 저장",
                        systemImage: "checkmark"
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canSave)
                .keyboardShortcut(.return, modifiers: .command)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
            .background(Color(nsColor: .windowBackgroundColor))
        }
        .onAppear {
            focusedField = .title
        }
    }

    private var titlePlaceholder: String {
        switch kind {
        case .personal: return "예: 통관부호, 법인카드 비밀번호, 복구 코드"
        case .apiKey: return "예: OpenAI API 키, Gemini API 키"
        case .webLogin: return "예: 국세청 홈택스, GitHub"
        }
    }

    private var valueFieldLabel: String {
        switch kind {
        case .personal: return "암호화 저장할 내용"
        case .apiKey: return "API 키 / 토큰 값"
        case .webLogin: return "비밀번호"
        }
    }

    private var valuePlaceholder: String {
        switch kind {
        case .personal: return "예: P123456789012"
        case .apiKey: return "예: sk-..."
        case .webLogin: return "비밀번호 입력"
        }
    }

    private func fieldBlock<Content: View>(label: String, required: Bool, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 4) {
                Text(label)
                    .font(.caption.weight(.semibold))
                if required {
                    Text("필수")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            content()
        }
    }

    private func save() {
        guard canSave else { return }
        let saved = model.saveSecret(
            title: title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? envKey : title,
            envKey: envKey,
            secretValue: secretValue,
            domain: kind == .webLogin ? domain : "",
            username: kind == .webLogin ? username : "",
            tagsRaw: tags,
            notes: notes,
            authLevel: authLevel,
            oneTime: oneTime,
            ttlMinutes: Int(ttlMinutes),
            preservingID: editingRecord?.id
        )
        secretValue = ""
        if let saved {
            onSaved(saved)
        }
    }
}

// MARK: - Tab 1: 활동 기록

private enum AuditFilterKind: String, CaseIterable, Identifiable {
    case all
    case succeeded
    case blockedOrFailed

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: return "전체"
        case .succeeded: return "승인 · 저장"
        case .blockedOrFailed: return "거절 · 만료"
        }
    }

    func matches(_ entry: AuditEntry) -> Bool {
        switch self {
        case .all:
            return true
        case .succeeded:
            switch entry.outcome {
            case .approved, .saved, .copied, .deleted:
                return true
            default:
                return false
            }
        case .blockedOrFailed:
            switch entry.outcome {
            case .denied, .timedOut, .unavailable, .missing, .expired:
                return true
            default:
                return false
            }
        }
    }
}

private struct AuditLogTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var filter: AuditFilterKind = .all

    private var visibleEntries: [AuditEntry] {
        model.auditEntries.filter { filter.matches($0) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("최근 활동 기록")
                    .font(.title3.bold())

                Picker("기록 필터", selection: $filter) {
                    ForEach(AuditFilterKind.allCases) { item in
                        Text(item.title).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 260)

                Spacer()

                Button {
                    model.refresh()
                } label: {
                    Label("새로고침", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)

            if model.auditEntries.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "list.bullet.rectangle")
                        .font(.system(size: 32))
                        .foregroundStyle(.secondary)
                    Text("기록된 활동이 없습니다")
                        .font(.headline)
                    Text("시크릿 저장, 복사, 원격 승인 내역이 실제 값 없이 안전하게 기록됩니다.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else if visibleEntries.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Text("선택한 필터에 해당하는 기록이 없습니다")
                        .font(.headline)
                    Button("전체 기록 보기") { filter = .all }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                List(visibleEntries) { entry in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: Self.outcomeIcon(entry.outcome))
                            .font(.body)
                            .foregroundStyle(Self.outcomeTint(entry.outcome))
                            .frame(width: 22)
                            .padding(.top, 2)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(Self.actionLabel(entry.action))
                                    .font(.callout.weight(.semibold))
                                if !entry.keys.isEmpty {
                                    Text(entry.keys.joined(separator: ", "))
                                        .font(.caption.monospaced())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.12), in: Capsule())
                                }
                                Text(Self.outcomeLabel(entry.outcome))
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(Self.outcomeTint(entry.outcome))
                            }

                            HStack(spacing: 6) {
                                Text("요청 앱: \(entry.callerProcess)")
                                if let method = entry.authMethod {
                                    Text("· \(Self.authMethodLabel(method))")
                                }
                                if let dev = entry.deviceName, !dev.isEmpty {
                                    Text("· \(dev)")
                                }
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)

                            if let cmd = entry.commandSummary, !cmd.isEmpty {
                                Text(cmd.replacingOccurrences(of: "\n", with: " "))
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.tertiary)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                            }
                        }

                        Spacer()

                        Text(entry.timestamp.formatted(date: .abbreviated, time: .shortened))
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    .padding(.vertical, 3)
                }
            }
        }
    }

    private static func actionLabel(_ action: String) -> String {
        switch action {
        case "run_with_broker": return "명령 실행"
        case "vault_save": return "항목 저장"
        case "vault_update": return "항목 수정"
        case "vault_delete": return "항목 삭제"
        case "clipboard_copy": return "클립보드 복사"
        case "request_secret_entry": return "원격 시크릿 입력"
        case "issue_lease": return "임대 발급"
        case "revoke_lease": return "임대 폐기"
        case "delegate_lease": return "임대 위임"
        case "http_with_lease": return "임대 HTTP 요청"
        case "exec_with_lease": return "임대 명령 실행"
        case "create_sealed_drop": return "1회 공유 봉투"
        case "web_login": return "웹 로그인"
        case "web_request": return "웹 요청"
        default: return action
        }
    }

    private static func outcomeLabel(_ outcome: AuditOutcome) -> String {
        switch outcome {
        case .approved: return "승인됨"
        case .denied: return "거절됨"
        case .timedOut: return "시간 초과"
        case .unavailable: return "인증 불가"
        case .missing: return "항목 없음"
        case .expired: return "만료됨"
        case .saved: return "저장됨"
        case .copied: return "복사됨"
        case .deleted: return "삭제됨"
        }
    }

    private static func outcomeIcon(_ outcome: AuditOutcome) -> String {
        switch outcome {
        case .approved, .saved: return "checkmark.circle.fill"
        case .copied: return "doc.on.doc.fill"
        case .deleted: return "trash.circle.fill"
        case .denied: return "xmark.circle.fill"
        case .timedOut, .expired: return "clock.badge.exclamationmark"
        case .unavailable, .missing: return "exclamationmark.triangle.fill"
        }
    }

    private static func outcomeTint(_ outcome: AuditOutcome) -> Color {
        switch outcome {
        case .approved, .saved, .copied: return .green
        case .deleted: return .secondary
        case .denied: return .red
        case .timedOut, .unavailable, .missing, .expired: return .orange
        }
    }

    private static func authMethodLabel(_ method: ApprovalAuthMethod) -> String {
        switch method {
        case .localBiometrics: return "Touch ID"
        case .localPasscode: return "Mac 암호"
        case .remoteIOSDeviceKey: return "iPhone Face ID"
        case .remoteWatchDeviceKey: return "Apple Watch"
        case .remoteMacDeviceKey: return "원격 Mac"
        case .remotePasskey: return "패스키"
        case .remoteSystemPassword: return "원격 암호"
        case .cachedSession: return "세션 유지"
        }
    }
}

// MARK: - Tab 2: 기기 및 설정 (Unified CloudKit, Devices, Policy & Advanced)

private struct DevicesAndSettingsTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var showingPairingHelp: Bool = false
    @State private var showBridgeAndLease: Bool = false
    @State private var showSwiftailAndQR: Bool = false
    @State private var pendingDeletePasskey: PasskeyCredentialDescriptor?
    @State private var pendingRemoveDevice: DeviceKeyDescriptor?

    @State private var bridgeKeyName = ""
    @State private var bridgeService = ""
    @State private var bridgeAccount = ""
    @State private var bridgeClass = "genp"
    @State private var peerDeviceName = "Owner iPhone"
    @State private var peerPublicKeyB64 = ""

    private var isCloudKitReady: Bool {
        model.settings.cloudKitSyncEnabled && !model.pairedDevices.isEmpty
    }

    private var isSwiftailStopped: Bool {
        model.swiftailSnapshot.state == .stopped || model.swiftailSnapshot.state == .failed
    }

    private static var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        if let build, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    var body: some View {
        Form {
            // 1. Live CloudKit / iPhone Connection Hero
            Section {
                HStack(spacing: 14) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill((isCloudKitReady ? Color.green : Color.orange).opacity(0.14))
                            .frame(width: 48, height: 48)
                        Image(systemName: isCloudKitReady ? "checkmark.shield.fill" : "icloud.and.arrow.up")
                            .font(.system(size: 22, weight: .semibold))
                            .foregroundStyle(isCloudKitReady ? .green : .orange)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(
                                isCloudKitReady
                                    ? "iPhone · Apple 기기 원격 승인 준비 완료"
                                    : "iCloud 기기 자동 동기화가 필요합니다"
                            )
                            .font(.headline)

                            Text("v\(Self.appVersionDisplay)")
                                .font(.caption2.monospaced())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.14), in: Capsule())
                                .foregroundStyle(.secondary)
                        }

                        Text(
                            isCloudKitReady
                                ? "신뢰 기기 \(model.pairedDevices.count)대 연결됨 · Mac 암호 없이 iPhone Face ID로 바로 승인·잠금 해제됩니다."
                                : "동일 Apple 계정의 iPhone/Watch 앱에서 동기화를 1회 실행하면 자동으로 연결됩니다."
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }

                    Spacer()

                    VStack(alignment: .trailing, spacing: 6) {
                        Button {
                            model.syncVaultNow()
                        } label: {
                            if model.isSyncingCloudKit {
                                HStack(spacing: 5) {
                                    ProgressView().controlSize(.small)
                                    Text("동기화 중…")
                                }
                            } else {
                                Label("지금 동기화", systemImage: "arrow.triangle.2.circlepath")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(model.isSyncingCloudKit)

                        HStack(spacing: 6) {
                            Button("대기 요청 확인") {
                                model.refreshRemoteRelayRequests()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)

                            Button {
                                showingPairingHelp = true
                            } label: {
                                Image(systemName: "questionmark.circle")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .accessibilityLabel("연결 도움말")
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            // 2. Incoming Cross-Device Requests (Only when present)
            if !model.remoteIncomingRequests.isEmpty {
                Section("도착한 교차 기기 승인 요청 (\(model.remoteIncomingRequests.count))") {
                    ForEach(model.remoteIncomingRequests, id: \.request.id) { env in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(env.request.keys.joined(separator: ", "))
                                    .font(.headline.monospaced())
                                Text(env.request.commandSummary ?? env.request.action ?? "보안 요청")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Button("거절", role: .destructive) {
                                model.respondToCrossMacRequest(env, approve: false)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)

                            Button("승인") {
                                model.respondToCrossMacRequest(env, approve: true)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                    }
                }
            }

            // 3. Trusted Devices
            Section("등록된 신뢰 기기 (\(model.pairedDevices.count))") {
                if model.pairedDevices.isEmpty {
                    Text("등록된 신뢰 기기가 없습니다. iPhone 앱에서 동기화를 누르거나 아래 수동 QR 페어링을 사용하세요.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(model.pairedDevices, id: \.deviceID) { dev in
                        HStack(spacing: 10) {
                            Image(systemName: Self.deviceIcon(for: dev.deviceName))
                                .font(.body)
                                .foregroundStyle(Color.accentColor)
                                .frame(width: 22)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(dev.deviceName)
                                    .font(.callout.weight(.medium))
                                Text("P-256 신뢰 키 · \(dev.deviceID.uuidString.prefix(8))…")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Label("연결됨", systemImage: "checkmark.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.green)
                            Button("제거", role: .destructive) {
                                pendingRemoveDevice = dev
                            }
                            .buttonStyle(.borderless)
                            .controlSize(.small)
                        }
                    }
                }
            }

            // 4. Security & Sync Policy
            Section("보안 및 동기화 정책") {
                Toggle("CloudKit Private DB 자동 동기화 및 교차 승인", isOn: $model.settings.cloudKitSyncEnabled)
                    .onChange(of: model.settings.cloudKitSyncEnabled) { _, _ in model.updateRemoteSettings() }

                Toggle("iPhone Face ID 원격 승인 및 잠금 해제 허용", isOn: $model.settings.allowRemoteIOSUnlock)
                    .onChange(of: model.settings.allowRemoteIOSUnlock) { _, _ in model.updateRemoteSettings() }

                Toggle("Apple Watch 고위험(.strict / 1회성 / 셸) 승인 허용", isOn: $model.settings.allowWatchHighRiskApprovals)
                    .onChange(of: model.settings.allowWatchHighRiskApprovals) { _, _ in model.updateRemoteSettings() }

                Toggle("원격 Mac 시스템 암호 대체 입력 허용 (권장: 꺼짐)", isOn: $model.settings.allowRemoteSystemPasswordFallback)
                    .onChange(of: model.settings.allowRemoteSystemPasswordFallback) { _, _ in model.updateRemoteSettings() }
            }

            // 5. Developer & Bridge Controls (Collapsible)
            Section {
                DisclosureGroup("macOS 키체인 브리지 · Capability Lease", isExpanded: $showBridgeAndLease) {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            LabeledContent("활성 에이전트 임대", value: "\(model.activeLeaseCount)건")
                            Spacer()
                            Button("모든 임대 즉시 폐기", role: .destructive) {
                                model.revokeAllLeases()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(model.activeLeaseCount == 0)
                        }

                        Divider()

                        Text("login.keychain-db 허용 목록 등록")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)

                        HStack(spacing: 8) {
                            TextField("Vault 키 이름", text: $bridgeKeyName)
                                .textFieldStyle(.roundedBorder)
                            TextField("Service / Server", text: $bridgeService)
                                .textFieldStyle(.roundedBorder)
                        }
                        HStack(spacing: 8) {
                            TextField("Account", text: $bridgeAccount)
                                .textFieldStyle(.roundedBorder)
                            Picker("종류", selection: $bridgeClass) {
                                Text("Generic").tag("genp")
                                Text("Internet").tag("inet")
                            }
                            .labelsHidden()
                            .frame(width: 100)
                            Button("등록") {
                                model.enrollBridgeItem(
                                    vaultKeyName: bridgeKeyName,
                                    service: bridgeService,
                                    account: bridgeAccount,
                                    itemClass: bridgeClass
                                )
                                bridgeKeyName = ""; bridgeService = ""; bridgeAccount = ""
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(bridgeKeyName.isEmpty || bridgeService.isEmpty || bridgeAccount.isEmpty)
                        }

                        Button("키체인 변경 감지 및 E2EE 미러링") {
                            model.syncBridgeDrift()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        ForEach(model.bridgedItems, id: \.id) { item in
                            HStack {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.vaultKeyName).font(.callout.monospaced().bold())
                                    Text("\(item.service) · \(item.account) (\(item.itemClass))")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("해제", role: .destructive) {
                                    model.removeBridgeItem(item)
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                    .padding(.top, 8)
                }

                DisclosureGroup("Swiftail P2P · 수동 QR 페어링 · Passkey (선택)", isExpanded: $showSwiftailAndQR) {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Label(
                                isSwiftailStopped ? "Swiftail P2P 대기 중 (CloudKit 사용 시 불필요)" : "Swiftail P2P 실행 중",
                                systemImage: isSwiftailStopped ? "pause.circle" : "checkmark.circle.fill"
                            )
                            .font(.callout)
                            .foregroundStyle(isSwiftailStopped ? Color.secondary : Color.green)
                            Spacer()
                            Button(isSwiftailStopped ? "Swiftail 시작" : "Swiftail 중지") {
                                model.toggleSwiftail()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        if let loginURL = model.swiftailSnapshot.loginURL {
                            Link("원격 네트워크 로그인 열기", destination: loginURL)
                                .font(.caption)
                        }

                        Divider()

                        HStack(spacing: 10) {
                            Button {
                                model.generatePairingInvite()
                            } label: {
                                Label(
                                    model.activePairingInvite == nil ? "수동 QR · 초대 링크 생성" : "초대 다시 만들기",
                                    systemImage: "qrcode"
                                )
                            }
                            .buttonStyle(.bordered)

                            if model.pairingLinkPreview != nil {
                                Button {
                                    model.copyPairingLink()
                                } label: {
                                    Label(
                                        model.didCopyPairingLink ? "복사됨" : "초대 링크 복사",
                                        systemImage: model.didCopyPairingLink ? "checkmark" : "doc.on.doc"
                                    )
                                }
                                .buttonStyle(.bordered)
                            }
                        }

                        if let qr = model.pairingQRImage, let sas = model.pairingSASCode, let invite = model.activePairingInvite {
                            HStack(alignment: .top, spacing: 16) {
                                Image(decorative: qr, scale: 1.0)
                                    .interpolation(.none)
                                    .resizable()
                                    .aspectRatio(1, contentMode: .fit)
                                    .frame(width: 150, height: 150)
                                    .padding(10)
                                    .background(Color.white, in: RoundedRectangle(cornerRadius: 10))
                                VStack(alignment: .leading, spacing: 8) {
                                    Text("양방향 확인 코드").font(.caption).foregroundStyle(.secondary)
                                    Text(sas).font(.title3.monospaced().bold()).textSelection(.enabled)
                                    Text("대상 Mac: \(invite.hostDisplayName)").font(.caption2).foregroundStyle(.secondary)
                                    HStack {
                                        TextField("기기 이름", text: $peerDeviceName)
                                            .textFieldStyle(.roundedBorder)
                                            .frame(width: 110)
                                        TextField("상대 기기 P-256 공개키 (Base64)", text: $peerPublicKeyB64)
                                            .textFieldStyle(.roundedBorder)
                                        Button("등록") {
                                            registerManualPeer()
                                        }
                                        .disabled(peerPublicKeyB64.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                    }
                                }
                            }
                        }

                        if !model.passkeys.isEmpty {
                            Divider()
                            Text("등록된 웹 패스키").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                            ForEach(model.passkeys, id: \.credentialID) { pk in
                                HStack {
                                    Text(pk.label).font(.callout)
                                    Spacer()
                                    Text(pk.rpID).font(.caption2.monospaced()).foregroundStyle(.secondary)
                                    Button(role: .destructive) {
                                        pendingDeletePasskey = pk
                                    } label: {
                                        Image(systemName: "trash")
                                    }
                                    .buttonStyle(.borderless)
                                    .accessibilityLabel("\(pk.label) 패스키 삭제")
                                }
                            }
                        }
                    }
                    .padding(.top, 8)
                }
            }
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showingPairingHelp) {
            MacPairingHelpSheetView()
        }
        .alert(
            "'\(pendingRemoveDevice?.deviceName ?? "")' 기기 등록을 해제할까요?",
            isPresented: Binding(
                get: { pendingRemoveDevice != nil },
                set: { if !$0 { pendingRemoveDevice = nil } }
            )
        ) {
            Button("제거", role: .destructive) {
                if let dev = pendingRemoveDevice {
                    model.removePairedDevice(dev)
                }
                pendingRemoveDevice = nil
            }
            Button("취소", role: .cancel) { pendingRemoveDevice = nil }
        } message: {
            Text("제거된 기기는 다시 CloudKit 동기화를 실행할 때까지 원격 승인에 사용할 수 없습니다.")
        }
        .alert(
            "'\(pendingDeletePasskey?.label ?? "")' 패스키를 삭제할까요?",
            isPresented: Binding(
                get: { pendingDeletePasskey != nil },
                set: { if !$0 { pendingDeletePasskey = nil } }
            )
        ) {
            Button("삭제", role: .destructive) {
                if let pk = pendingDeletePasskey {
                    model.deletePasskey(pk)
                }
                pendingDeletePasskey = nil
            }
            Button("취소", role: .cancel) { pendingDeletePasskey = nil }
        } message: {
            Text("삭제한 패스키는 원격 웹 인증에 더 이상 사용할 수 없습니다.")
        }
    }

    private func registerManualPeer() {
        let trimmed = peerPublicKeyB64.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: ":", maxSplits: 1).map(String.init)
        let parsedID: UUID
        let rawB64: String
        if parts.count == 2, let uuid = UUID(uuidString: parts[0]) {
            parsedID = uuid
            rawB64 = parts[1]
        } else {
            parsedID = UUID()
            rawB64 = trimmed
        }
        if let data = Data(base64Encoded: rawB64) {
            model.completePairingHandshake(iosPublicKey: data, deviceName: peerDeviceName, deviceID: parsedID)
            peerPublicKeyB64 = ""
        } else {
            model.setBanner(.error, "유효한 Base64 P-256 공개키를 입력하세요.")
        }
    }

    private static func deviceIcon(for name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("watch") { return "applewatch" }
        if lower.contains("ipad") { return "ipad" }
        if lower.contains("mac") { return "laptopcomputer" }
        return "iphone"
    }
}

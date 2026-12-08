import KcSecretAppCore
import KcSecretDomain
import KcSecretDesign
import SwiftUI

/// What to do with an existing absolute expiration while editing.
private enum ExpiryChoice: String, CaseIterable, Identifiable {
    case keep
    case change
    case clear

    var id: String { rawValue }

    var title: String {
        switch self {
        case .keep: return "유지"
        case .change: return "변경"
        case .clear: return "만료 해제"
        }
    }
}

struct VaultItemComposerView: View {
    @ObservedObject var model: KCSecretMacAppModel
    let editingRecord: SecretRecordMetadata?
    let onCancel: () -> Void
    let onSaved: (SecretRecordMetadata) -> Void

    @State private var kind: VaultItemKind
    @State private var title: String
    @State private var envKey: String
    @State private var secretValue: String = ""
    /// While editing, the stored secret is kept (`SecretDraft.secret == nil`) until the user opts to replace it.
    @State private var replacesStoredSecret: Bool
    @State private var showSecretPlaintext: Bool = false
    @State private var isMultilineSecret: Bool = false
    @State private var isLoadingCurrentValue: Bool = false
    @State private var domain: String
    @State private var username: String
    @State private var tags: String
    @State private var notes: String
    @State private var authLevel: SecretAuthLevel
    @State private var oneTime: Bool
    @State private var ttlMinutes: String = ""
    @State private var expiryChoice: ExpiryChoice = .keep
    @State private var showAdvancedOptions: Bool
    @State private var isSaving: Bool = false
    @State private var saveError: String?
    @FocusState private var focusedField: Field?

    private enum Field: Hashable {
        case title
        case secret
    }

    init(
        model: KCSecretMacAppModel,
        editingRecord: SecretRecordMetadata?,
        onCancel: @escaping () -> Void,
        onSaved: @escaping (SecretRecordMetadata) -> Void
    ) {
        self.model = model
        self.editingRecord = editingRecord
        self.onCancel = onCancel
        self.onSaved = onSaved

        if let record = editingRecord {
            _kind = State(initialValue: VaultItemKind.infer(from: record))
            _title = State(initialValue: record.title)
            _envKey = State(initialValue: record.envKey ?? "")
            _replacesStoredSecret = State(initialValue: false)
            _domain = State(initialValue: record.domain ?? "")
            _username = State(initialValue: record.username ?? "")
            _tags = State(initialValue: record.tags.joined(separator: ", "))
            _notes = State(initialValue: record.notes ?? "")
            _authLevel = State(initialValue: record.policy.authLevel)
            _oneTime = State(initialValue: record.policy.oneTime)
            let hasAdvanced = !record.tags.isEmpty || !(record.notes ?? "").isEmpty
                || record.policy.oneTime || record.policy.expiresAt != nil
            _showAdvancedOptions = State(initialValue: hasAdvanced)
        } else {
            _kind = State(initialValue: .personal)
            _title = State(initialValue: "")
            _envKey = State(initialValue: "")
            _replacesStoredSecret = State(initialValue: true)
            _domain = State(initialValue: "")
            _username = State(initialValue: "")
            _tags = State(initialValue: "")
            _notes = State(initialValue: "")
            _authLevel = State(initialValue: .standard)
            _oneTime = State(initialValue: false)
            _showAdvancedOptions = State(initialValue: false)
        }
    }

    // MARK: Derived state

    private var existingExpiry: Date? { editingRecord?.policy.expiresAt }

    private var hasName: Bool {
        !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !envKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var needsSecretInput: Bool { editingRecord == nil || replacesStoredSecret }

    private var parsedTTL: Int? {
        let trimmed = ttlMinutes.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let minutes = Int(trimmed), minutes > 0 else { return -1 }
        return minutes
    }

    private var expiryMode: ExpiryEditMode {
        if existingExpiry != nil {
            switch expiryChoice {
            case .keep: return .keepExisting
            case .clear: return .clear
            case .change: return .setTTLMinutes(parsedTTL ?? 0)
            }
        }
        if let minutes = parsedTTL { return .setTTLMinutes(minutes) }
        return .keepExisting
    }

    private var expiryIsValid: Bool {
        if existingExpiry != nil, expiryChoice != .change { return true }
        if existingExpiry != nil { return (parsedTTL ?? 0) > 0 }
        return parsedTTL != -1
    }

    private var canSave: Bool {
        hasName && (!needsSecretInput || !secretValue.isEmpty) && expiryIsValid && !isSaving
    }

    private var validationHint: String? {
        if !hasName && needsSecretInput && secretValue.isEmpty {
            return "이름과 암호화 저장할 내용을 입력하세요."
        }
        if !hasName { return "항목 이름을 입력하세요." }
        if needsSecretInput && secretValue.isEmpty { return "암호화 저장할 내용을 입력하세요." }
        if !expiryIsValid { return "만료 시간은 1분 이상의 정수여야 합니다." }
        return nil
    }

    private var secretLineCount: Int {
        secretValue.isEmpty ? 0 : secretValue.split(separator: "\n", omittingEmptySubsequences: false).count
    }

    private func makeDraft() -> SecretDraft {
        let trimmedEnv = envKey.trimmingCharacters(in: .whitespacesAndNewlines)
        return SecretDraft(
            title: title,
            envKey: trimmedEnv.isEmpty ? nil : trimmedEnv,
            secret: needsSecretInput ? secretValue : nil,
            domain: kind == .webLogin ? domain : nil,
            username: kind == .webLogin ? username : nil,
            tags: tags,
            notes: notes,
            kind: kind,
            oneTime: oneTime,
            authLevel: authLevel,
            expiryMode: expiryMode
        )
    }

    // MARK: Body

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    headerAndKind
                    coreFieldsCard
                    advancedOptions
                }
                .padding(20)
            }

            Divider()
            actionBar
        }
        .onAppear {
            focusedField = .title
        }
        .onChange(of: model.isUnlocked) { _, unlocked in
            // The secret never outlives an unlocked session.
            if !unlocked { secretValue = "" }
        }
        .onDisappear {
            secretValue = ""
        }
    }

    private var headerAndKind: some View {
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
                ForEach(VaultItemKind.allCases, id: \.self) { itemKind in
                    Label(itemKind.title, systemImage: itemKind.systemImage).tag(itemKind)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .disabled(isSaving)
        }
    }

    private var coreFieldsCard: some View {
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

            secretValueBlock

            VStack(alignment: .leading, spacing: 6) {
                Text("승인 정책")
                    .font(.caption.weight(.semibold))
                Picker("승인 정책", selection: $authLevel) {
                    Text("기본 · 5분 유지").tag(SecretAuthLevel.standard)
                    Text("엄격 · 매번 인증").tag(SecretAuthLevel.strict)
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
        .disabled(isSaving)
    }

    // MARK: Secret value

    @ViewBuilder
    private var secretValueBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(valueFieldLabel)
                    .font(.caption.weight(.semibold))
                Text(needsSecretInput ? "필수 · E2EE 암호화" : "저장된 값 유지 중")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                if needsSecretInput {
                    Toggle("여러 줄", isOn: $isMultilineSecret)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                        // A single-line field cannot hold newlines; never drop them silently.
                        .disabled(secretValue.contains("\n"))
                        .help(secretValue.contains("\n") ? "줄바꿈이 있는 값은 여러 줄 모드를 끌 수 없습니다." : "")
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
            }

            if !needsSecretInput {
                keepStoredSecretRow
            } else if isMultilineSecret {
                if showSecretPlaintext {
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
                } else {
                    maskedMultilinePreview
                }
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
    }

    /// No plaintext anywhere in the view or the accessibility tree: only fixed bullets plus line/character counts.
    private var maskedMultilinePreview: some View {
        let lines = secretLineCount
        return VStack(alignment: .leading, spacing: 6) {
            if secretValue.isEmpty {
                Text("입력된 내용 없음")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(0..<min(lines, 5), id: \.self) { _ in
                    Text("••••••••••••")
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                if lines > 5 {
                    Text("… 외 \(lines - 5)줄")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            HStack {
                Text("\(lines)줄 · \(secretValue.count)자 (숨김)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Button(secretValue.isEmpty ? "입력하려면 '보기'" : "편집하려면 '보기'") {
                    showSecretPlaintext = true
                    focusedField = .secret
                }
                .buttonStyle(.link)
                .font(.caption)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, minHeight: 96, alignment: .topLeading)
        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
        .overlay(
            RoundedRectangle(cornerRadius: 6)
                .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            secretValue.isEmpty
                ? "여러 줄 비밀 값 입력란, 비어 있음, 숨김"
                : "여러 줄 비밀 값, \(lines)줄, \(secretValue.count)자, 숨김"
        )
    }

    private var keepStoredSecretRow: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.fill")
                .foregroundStyle(.secondary)
            Text("저장된 값은 그대로 유지됩니다. 이름·정책만 바꿔도 값은 변경되지 않습니다.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button("값 변경") {
                replacesStoredSecret = true
                focusedField = .secret
            }
            .controlSize(.small)
            Button {
                loadCurrentValue()
            } label: {
                if isLoadingCurrentValue {
                    ProgressView().controlSize(.small)
                } else {
                    Text("현재 값 불러와 수정")
                }
            }
            .controlSize(.small)
            .disabled(isLoadingCurrentValue)
            .help("본인 인증 후 현재 값을 불러옵니다.")
        }
        .padding(10)
        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
        .overlay(
            RoundedRectangle(cornerRadius: 6)
                .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
        )
    }

    private func loadCurrentValue() {
        guard let record = editingRecord, !isLoadingCurrentValue else { return }
        isLoadingCurrentValue = true
        Task {
            let value = await model.revealSecret(for: record)
            isLoadingCurrentValue = false
            guard let value, model.isUnlocked else { return }
            secretValue = value
            isMultilineSecret = value.contains("\n")
            replacesStoredSecret = true
            focusedField = .secret
        }
    }

    // MARK: Advanced options

    private var advancedOptions: some View {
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
                Toggle("일회용 (첫 사용 후 자동 삭제)", isOn: $oneTime)
                expirySection
            }
            .padding(.top, 10)
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color(nsColor: .separatorColor).opacity(0.75), lineWidth: 0.75)
        )
        .disabled(isSaving)
    }

    @ViewBuilder
    private var expirySection: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let existingExpiry {
                HStack(spacing: 6) {
                    Image(systemName: existingExpiry <= Date() ? "clock.badge.exclamationmark" : "clock")
                        .foregroundStyle(existingExpiry <= Date() ? .red : .secondary)
                    Text("현재 만료: \(existingExpiry.formatted(date: .abbreviated, time: .shortened))\(existingExpiry <= Date() ? " (만료됨)" : "")")
                        .font(.caption.weight(.medium))
                }
                Picker("만료 설정", selection: $expiryChoice) {
                    ForEach(ExpiryChoice.allCases) { choice in
                        Text(choice.title).tag(choice)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                Text(expiryChoiceHelp)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if existingExpiry == nil || expiryChoice == .change {
                HStack(spacing: 6) {
                    Text(existingExpiry == nil ? "유효 시간(분)" : "지금부터 유효 시간(분)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("없음", text: $ttlMinutes)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 72)
                }
            }
        }
    }

    private var expiryChoiceHelp: String {
        switch expiryChoice {
        case .keep: return "현재 만료 시각을 그대로 유지합니다. 이름을 바꿔도 만료는 지워지지 않습니다."
        case .change: return "저장하는 시점부터 입력한 시간 뒤로 만료 시각을 다시 설정합니다."
        case .clear: return "만료 시각을 지워 항목이 자동 만료되지 않게 합니다."
        }
    }

    // MARK: Action bar

    private var actionBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let saveError {
                Label("저장하지 못했습니다: \(saveError) 입력한 내용은 그대로 남아 있습니다.", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 12) {
                Button("취소") {
                    secretValue = ""
                    onCancel()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)
                .disabled(isSaving)

                if let hint = validationHint {
                    Text(hint)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if model.cloudKitSyncEnabled {
                    Label("저장 시 CloudKit 동기화 요청", systemImage: "icloud")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Button {
                    save()
                } label: {
                    if isSaving {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("저장 중…")
                        }
                    } else {
                        Label(
                            editingRecord == nil ? "보관함에 저장" : "변경 사항 저장",
                            systemImage: "checkmark"
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canSave)
                .keyboardShortcut(.return, modifiers: .command)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    // MARK: Helpers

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

    /// The secret is cleared only after the core confirmed the save. A failure keeps every field and shows the error inline.
    private func save() {
        guard canSave else { return }
        isSaving = true
        saveError = nil
        let draft = makeDraft()
        let preservingID = editingRecord?.id
        Task { @MainActor in
            do {
                let saved = try model.saveSecret(draft, preservingID: preservingID)
                secretValue = ""
                isSaving = false
                onSaved(saved)
            } catch {
                saveError = error.localizedDescription
                isSaving = false
            }
        }
    }
}

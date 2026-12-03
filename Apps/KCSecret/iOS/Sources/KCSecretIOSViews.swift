import KcSecretDomain
import KcSecretProtocol
import SwiftUI

// MARK: - Shared Status Banner

struct StatusBannerView: View {
    let banner: StatusBannerMessage
    var onDismiss: (() -> Void)? = nil

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: banner.kind.systemImage)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(banner.kind.tint)
                .padding(.top, 1)

            Text(banner.text)
                .font(.footnote)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 4)

            if let onDismiss {
                Button {
                    onDismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(4)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("알림 닫기")
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(banner.kind.tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(banner.kind.tint.opacity(0.25), lineWidth: 1)
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(banner.kind.accessibilityPrefix): \(banner.text)")
    }
}

// MARK: - Lock Screen

struct LockScreenView: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @State private var didAutoAttemptUnlock: Bool = false

    var body: some View {
        VStack(spacing: 22) {
            Spacer()

            Image("BrandIcon")
                .resizable()
                .frame(width: 96, height: 96)
                .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
                .shadow(color: .indigo.opacity(0.25), radius: 14, y: 6)

            VStack(spacing: 8) {
                Text(model.pendingApprovalPromptFromPush ? "승인 요청 도착" : "kc-secret")
                    .font(.largeTitle.bold())

                Text(
                    model.pendingApprovalPromptFromPush
                        ? "Mac에서 보안 키 접근 승인을 요청했습니다. Face ID로 잠금을 해제하면 승인 화면으로 바로 이동합니다."
                        : "Face ID 또는 기기 암호로 잠금을 해제해 보관함과 Mac 승인 요청을 관리하세요."
                )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 28)
            }

            Button {
                model.unlock()
            } label: {
                Label("Face ID로 잠금 해제", systemImage: "faceid")
                    .frame(maxWidth: 260)
            }
            .buttonStyle(.borderedProminent)
            .tint(.indigo)
            .controlSize(.large)

            if let banner = model.statusBanner {
                StatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
                .padding(.horizontal, 24)
            }

            Spacer()

            Text("v\(model.appVersionDisplay)")
                .font(.caption2.monospaced())
                .foregroundStyle(.tertiary)
        }
        .padding()
        .task {
            guard !didAutoAttemptUnlock else { return }
            didAutoAttemptUnlock = true
            model.unlock()
        }
    }
}

// MARK: - Tab 0: 보관함 (Vault)

struct IOSVaultView: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @State private var showingAddSheet = false
    @State private var showingWebCredentialSheet = false
    @State private var selectedRecord: SecretRecordMetadata?
    @State private var pendingDeleteRecord: SecretRecordMetadata?

    var body: some View {
        NavigationStack {
            Group {
                if model.records.isEmpty {
                    emptyVaultView
                } else {
                    vaultListView
                }
            }
            .refreshable { await model.syncVaultWithCloudKitAsync(silent: false) }
            .navigationTitle("보관함")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        model.lock()
                    } label: {
                        Label("잠금", systemImage: "lock.fill")
                    }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    if model.isSyncingVault {
                        ProgressView()
                            .controlSize(.small)
                            .accessibilityLabel("보관함 동기화 중")
                    }
                    Menu {
                        Button {
                            showingWebCredentialSheet = true
                        } label: {
                            Label("웹 로그인 추가 (iCloud 암호)", systemImage: "key.icloud.fill")
                        }

                        Button {
                            showingAddSheet = true
                        } label: {
                            Label("API 키 · 시크릿 추가", systemImage: "key.fill")
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("새 항목 추가")
                }
            }
            .sheet(isPresented: $showingWebCredentialSheet) {
                WebCredentialRegistrationSheet(model: model, isPresented: $showingWebCredentialSheet)
            }
            .sheet(isPresented: $showingAddSheet) {
                NewSecretSheet(model: model, isPresented: $showingAddSheet)
            }
            .sheet(item: $selectedRecord) { record in
                SecretDetailSheet(model: model, record: record)
            }
            .confirmationDialog(
                "'\(pendingDeleteRecord?.title ?? "")' 항목을 삭제할까요?",
                isPresented: Binding(
                    get: { pendingDeleteRecord != nil },
                    set: { if !$0 { pendingDeleteRecord = nil } }
                ),
                titleVisibility: .visible
            ) {
                Button("영구 삭제", role: .destructive) {
                    if let record = pendingDeleteRecord {
                        model.deleteRecord(record)
                    }
                    pendingDeleteRecord = nil
                }
                Button("취소", role: .cancel) {
                    pendingDeleteRecord = nil
                }
            } message: {
                Text("삭제된 항목은 보관함에서 영구적으로 제거되며 복구할 수 없습니다.")
            }
        }
    }

    private var emptyVaultView: some View {
        ScrollView {
            VStack(spacing: 20) {
                if let banner = model.statusBanner {
                    StatusBannerView(banner: banner) {
                        model.dismissBanner()
                    }
                }

                VStack(spacing: 14) {
                    Image(systemName: "key.horizontal.fill")
                        .font(.system(size: 46))
                        .foregroundStyle(.indigo)
                        .padding(.top, 24)

                    Text("저장된 항목이 없습니다")
                        .font(.title3.bold())

                    Text("웹사이트 로그인이나 API 키를 안전하게 보관하고, Mac 요청 시 Face ID로 바로 승인하세요.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 12)
                }

                VStack(spacing: 10) {
                    Button {
                        showingWebCredentialSheet = true
                    } label: {
                        Label("웹 로그인 추가 (iCloud 암호)", systemImage: "key.icloud.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.indigo)
                    .controlSize(.large)

                    Button {
                        showingAddSheet = true
                    } label: {
                        Label("API 키 · 시크릿 추가", systemImage: "key.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)

                    if !model.isDevicePaired {
                        Button {
                            model.selectedTab = .pairing
                        } label: {
                            Label("Mac 연결하기", systemImage: "qrcode")
                                .font(.subheadline.weight(.medium))
                        }
                        .padding(.top, 8)
                    }
                }
                .padding(.top, 4)
            }
            .padding(20)
        }
    }

    private var vaultListView: some View {
        List {
            if let banner = model.statusBanner {
                Section {
                    StatusBannerView(banner: banner) {
                        model.dismissBanner()
                    }
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    .listRowBackground(Color.clear)
                }
            }

            if !model.allTags.isEmpty {
                Section {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            tagFilterChip(title: "전체", isSelected: model.selectedTag == nil) {
                                model.selectedTag = nil
                            }
                            ForEach(model.allTags, id: \.self) { tag in
                                tagFilterChip(title: tag, isSelected: model.selectedTag == tag) {
                                    model.selectedTag = (model.selectedTag == tag) ? nil : tag
                                }
                            }
                        }
                        .padding(.horizontal, 2)
                    }
                }
                .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                .listRowBackground(Color.clear)
            }

            if model.filteredRecords.isEmpty {
                Section {
                    VStack(spacing: 12) {
                        Image(systemName: "magnifyingglass")
                            .font(.title)
                            .foregroundStyle(.secondary)
                        Text("검색 결과가 없습니다")
                            .font(.headline)
                        Text("검색어나 선택한 태그 필터를 변경해 보세요.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button("필터 초기화") {
                            model.searchText = ""
                            model.selectedTag = nil
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
                }
            } else {
                Section {
                    ForEach(model.filteredRecords, id: \.id) { record in
                        Button {
                            selectedRecord = record
                        } label: {
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(record.title)
                                        .font(.headline)
                                        .foregroundStyle(.primary)

                                    HStack(spacing: 6) {
                                        if let key = record.envKey, !key.isEmpty {
                                            Text(key)
                                                .font(.caption.monospaced())
                                                .foregroundStyle(.secondary)
                                            Text("·")
                                                .foregroundStyle(.tertiary)
                                        }
                                        Text(record.maskedPreview)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }

                                    if let boundDomain = record.domain, !boundDomain.isEmpty {
                                        HStack(spacing: 5) {
                                            Label(boundDomain, systemImage: "globe")
                                            if let user = record.username, !user.isEmpty {
                                                Text("· \(user)")
                                            }
                                        }
                                        .font(.caption2)
                                        .foregroundStyle(.indigo)
                                    }
                                }

                                Spacer()

                                if model.lastCopiedRecordID == record.id {
                                    Label("복사됨", systemImage: "checkmark.circle.fill")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.green)
                                } else {
                                    Button {
                                        model.copySecretWithAutoClear(record)
                                    } label: {
                                        Image(systemName: "doc.on.doc")
                                            .foregroundStyle(.indigo)
                                    }
                                    .buttonStyle(.borderless)
                                    .accessibilityLabel("'\(record.title)' 값 복사")
                                }
                            }
                            .padding(.vertical, 2)
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) {
                                pendingDeleteRecord = record
                            } label: {
                                Label("삭제", systemImage: "trash")
                            }
                        }
                    }
                }
            }
        }
        .searchable(text: $model.searchText, prompt: "이름, 도메인, 키 또는 태그 검색")
    }

    @ViewBuilder
    private func tagFilterChip(title: String, isSelected: Bool, action: @escaping () -> Void) -> some View {
        if isSelected {
            Button(action: action) {
                Label(title, systemImage: "checkmark")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(.indigo)
            .controlSize(.small)
        } else {
            Button(title, action: action)
                .font(.caption)
                .buttonStyle(.bordered)
                .controlSize(.small)
        }
    }
}

extension SecretRecordMetadata: @retroactive Identifiable {}

// MARK: - Detail / Edit Sheet

struct SecretDetailSheet: View {
    @ObservedObject var model: KCSecretIOSAppModel
    let record: SecretRecordMetadata
    @Environment(\.dismiss) private var dismiss

    @State private var isEditing: Bool = false
    @State private var title: String
    @State private var envKey: String
    @State private var domain: String
    @State private var username: String
    @State private var tagsRaw: String
    @State private var notes: String
    @State private var newSecretValue: String = ""
    @State private var authLevel: SecretAuthLevel
    @State private var oneTime: Bool
    @State private var inlineError: String?
    @State private var showingDeleteConfirm: Bool = false
    @State private var copiedFeedback: Bool = false

    init(model: KCSecretIOSAppModel, record: SecretRecordMetadata) {
        self.model = model
        self.record = record
        _title = State(initialValue: record.title)
        _envKey = State(initialValue: record.envKey ?? "")
        _domain = State(initialValue: record.domain ?? "")
        _username = State(initialValue: record.username ?? "")
        _tagsRaw = State(initialValue: record.tags.joined(separator: ", "))
        _notes = State(initialValue: record.notes ?? "")
        _authLevel = State(initialValue: record.policy.effectiveAuthLevel)
        _oneTime = State(initialValue: record.policy.oneTime)
    }

    var body: some View {
        NavigationStack {
            Form {
                if let inlineError {
                    Section {
                        StatusBannerView(banner: StatusBannerMessage(kind: .error, text: inlineError)) {
                            self.inlineError = nil
                        }
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                if isEditing {
                    editSections
                } else {
                    detailSections
                }
            }
            .navigationTitle(isEditing ? "항목 편집" : record.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(isEditing ? "취소" : "닫기") {
                        if isEditing {
                            isEditing = false
                            inlineError = nil
                        } else {
                            dismiss()
                        }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isEditing {
                        Button("저장") {
                            let error = model.updateRecordMetadata(
                                existing: record,
                                title: title,
                                envKey: envKey,
                                newSecretValue: newSecretValue,
                                domain: domain,
                                username: username,
                                tagsRaw: tagsRaw,
                                notes: notes,
                                authLevel: authLevel,
                                oneTime: oneTime
                            )
                            if let error {
                                inlineError = error
                            } else {
                                dismiss()
                            }
                        }
                        .disabled(title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && envKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    } else {
                        Button("편집") {
                            isEditing = true
                        }
                    }
                }
            }
            .confirmationDialog(
                "'\(record.title)' 항목을 삭제할까요?",
                isPresented: $showingDeleteConfirm,
                titleVisibility: .visible
            ) {
                Button("영구 삭제", role: .destructive) {
                    model.deleteRecord(record)
                    dismiss()
                }
                Button("취소", role: .cancel) {}
            } message: {
                Text("삭제된 항목은 보관함에서 영구적으로 제거되며 복구할 수 없습니다.")
            }
        }
    }

    @ViewBuilder
    private var detailSections: some View {
        Section {
            Button {
                model.copySecretWithAutoClear(record) {
                    copiedFeedback = true
                }
            } label: {
                HStack {
                    Spacer()
                    if copiedFeedback || model.lastCopiedRecordID == record.id {
                        Label("복사됨 (30초 후 삭제)", systemImage: "checkmark.circle.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.green)
                    } else {
                        Label("Face ID로 값 복사", systemImage: "faceid")
                            .font(.subheadline.weight(.semibold))
                    }
                    Spacer()
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(copiedFeedback || model.lastCopiedRecordID == record.id ? .green.opacity(0.15) : .indigo)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))

            Button {
                model.createOfflineSealedDrop(for: record)
            } label: {
                HStack {
                    Spacer()
                    Label("오프라인 1회용 Sealed Drop 생성", systemImage: "paperplane.circle.fill")
                        .font(.subheadline.weight(.medium))
                    Spacer()
                }
            }
            .buttonStyle(.bordered)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 4, trailing: 0))
        }

        Section("기본 정보") {
            LabeledContent("표시 이름", value: record.title)
            if let key = record.envKey, !key.isEmpty {
                LabeledContent("키 이름", value: key)
                    .font(.callout.monospaced())
            }
            LabeledContent("값 미리보기", value: record.maskedPreview)
                .font(.callout.monospaced())
            if let domain = record.domain, !domain.isEmpty {
                LabeledContent("웹사이트 주소", value: domain)
            }
            if let username = record.username, !username.isEmpty {
                LabeledContent("아이디 / 이메일", value: username)
            }
        }

        Section("보안 정책") {
            LabeledContent(
                "승인 정책",
                value: record.policy.effectiveAuthLevel == .strict ? "엄격 · 매번 Face ID" : "기본 · 5분 유지"
            )
            if record.policy.oneTime {
                LabeledContent("일회용", value: "첫 사용 후 자동 삭제")
            }
            if !record.tags.isEmpty {
                LabeledContent("태그", value: record.tags.joined(separator: ", "))
            }
            if let notes = record.notes, !notes.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("메모")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(notes)
                        .font(.subheadline)
                }
            }
        }

        Section {
            Button(role: .destructive) {
                showingDeleteConfirm = true
            } label: {
                Label("이 항목 삭제", systemImage: "trash")
                    .frame(maxWidth: .infinity, alignment: .center)
            }
        }
    }

    @ViewBuilder
    private var editSections: some View {
        Section("기본 정보") {
            TextField("표시 이름", text: $title)
            TextField("키 이름 (예: OPENAI_API_KEY)", text: $envKey)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
            SecureField("새 비밀번호 / 시크릿 값 (변경 시에만 입력)", text: $newSecretValue)
                .textContentType(.password)
        }

        Section("웹사이트 연결 (선택)") {
            TextField("웹사이트 주소 (예: news.hada.io)", text: $domain)
                .textContentType(.URL)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            TextField("아이디 / 이메일", text: $username)
                .textContentType(.username)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
        }

        Section("정책 및 메모") {
            Picker("승인 정책", selection: $authLevel) {
                Text("기본 · 5분 유지").tag(SecretAuthLevel.standard)
                Text("엄격 · 매번 Face ID").tag(SecretAuthLevel.strict)
            }
            Toggle("일회용 (첫 사용 후 삭제)", isOn: $oneTime)
            TextField("태그 (쉼표로 구분)", text: $tagsRaw)
            TextField("메모", text: $notes)
        }
    }
}

// MARK: - Sheet: API 키 · 시크릿 추가

struct NewSecretSheet: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @Binding var isPresented: Bool

    @State private var title = ""
    @State private var envKey = ""
    @State private var secretValue = ""
    @State private var domain = ""
    @State private var username = ""
    @State private var tags = ""
    @State private var notes = ""
    @State private var authLevel: SecretAuthLevel = .standard
    @State private var oneTime = false
    @State private var inlineError: String?
    @State private var showAdvanced = false

    var body: some View {
        NavigationStack {
            Form {
                if let inlineError {
                    Section {
                        StatusBannerView(banner: StatusBannerMessage(kind: .error, text: inlineError)) {
                            self.inlineError = nil
                        }
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                Section("시크릿 정보") {
                    TextField("이름 (예: OpenAI API 키)", text: $title)
                    TextField("환경변수 키 (예: OPENAI_API_KEY)", text: $envKey)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                    SecureField("비밀번호 또는 시크릿 값", text: $secretValue)
                        .textContentType(.password)
                }

                Section {
                    DisclosureGroup("고급 설정 (도메인 · 정책 · 메모)", isExpanded: $showAdvanced) {
                        TextField("웹사이트 주소 (선택, 예: news.hada.io)", text: $domain)
                            .textContentType(.URL)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("아이디 / 이메일 (선택)", text: $username)
                            .textContentType(.username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("태그 (쉼표로 구분)", text: $tags)
                        TextField("메모", text: $notes)
                        Picker("승인 정책", selection: $authLevel) {
                            Text("기본 · 5분 유지").tag(SecretAuthLevel.standard)
                            Text("엄격 · 매번 Face ID").tag(SecretAuthLevel.strict)
                        }
                        Toggle("일회용 (첫 사용 후 삭제)", isOn: $oneTime)
                    }
                }
            }
            .navigationTitle("API 키 · 시크릿 추가")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("취소") { isPresented = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("저장") {
                        let result = model.saveSecret(
                            title: title,
                            envKey: envKey,
                            secretValue: secretValue,
                            domain: domain,
                            username: username,
                            tagsRaw: tags,
                            notes: notes,
                            authLevel: authLevel,
                            oneTime: oneTime
                        )
                        switch result {
                        case .success:
                            isPresented = false
                        case .failure(let error):
                            inlineError = "저장하지 못했습니다: \(error.localizedDescription)"
                        }
                    }
                    .disabled(secretValue.isEmpty || (title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && envKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                }
            }
        }
    }
}

// MARK: - Sheet: 웹 로그인 추가 (iCloud 암호 AutoFill)

struct WebCredentialRegistrationSheet: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @Binding var isPresented: Bool

    private enum Field: Hashable {
        case domain
        case username
        case password
    }

    @FocusState private var focusedField: Field?
    @State private var domainInput: String = ""
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var keyName: String = ""
    @State private var didManuallyEditKeyName: Bool = false
    @State private var title: String = ""
    @State private var authLevel: SecretAuthLevel = .standard
    @State private var showAdvanced: Bool = false
    @State private var inlineError: String?

    private var normalizedDomainPreview: String? {
        let trimmed = domainInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return WebDomainPolicy.normalizeDomain(trimmed, extractFromURL: true)
    }

    private var suggestedKey: String {
        WebDomainPolicy.suggestedPasswordKeyName(for: domainInput)
    }

    var body: some View {
        NavigationStack {
            Form {
                if let inlineError {
                    Section {
                        StatusBannerView(banner: StatusBannerMessage(kind: .error, text: inlineError)) {
                            self.inlineError = nil
                        }
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        TextField("웹사이트 주소 (예: news.hada.io)", text: $domainInput)
                            .textContentType(.URL)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.next)
                            .focused($focusedField, equals: .domain)
                            .onSubmit { focusedField = .username }
                            .onChange(of: domainInput) { _, newValue in
                                inlineError = nil
                                if !didManuallyEditKeyName {
                                    keyName = WebDomainPolicy.suggestedPasswordKeyName(for: newValue)
                                }
                            }

                        if let normalized = normalizedDomainPreview {
                            Label(normalized, systemImage: "checkmark.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.green)
                        }
                    }

                    TextField("아이디 / 이메일", text: $username)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .username)
                        .onSubmit { focusedField = .password }

                    SecureField("비밀번호", text: $password)
                        .textContentType(.password)
                        .submitLabel(.done)
                        .focused($focusedField, equals: .password)
                        .onSubmit { submit() }
                } header: {
                    Text("웹 로그인 정보")
                } footer: {
                    Text("키보드 위 🔑 '암호'를 눌러 iCloud 암호에서 불러오세요.")
                }

                Section {
                    DisclosureGroup("고급 설정 (자동 입력됨)", isExpanded: $showAdvanced) {
                        TextField("Vault 키 이름 (예: GEEKNEWS_PASSWORD)", text: Binding(
                            get: { keyName },
                            set: { newValue in
                                keyName = newValue
                                didManuallyEditKeyName = !newValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            }
                        ))
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()

                        TextField("표시 이름 (선택)", text: $title)

                        Picker("승인 정책", selection: $authLevel) {
                            Text("기본 · 5분 유지").tag(SecretAuthLevel.standard)
                            Text("엄격 · 매번 Face ID").tag(SecretAuthLevel.strict)
                        }
                    }
                }
            }
            .navigationTitle("웹 로그인 추가")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                focusedField = .domain
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("취소") { isPresented = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("저장") {
                        submit()
                    }
                    .disabled(domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty)
                }
            }
        }
    }

    private func submit() {
        let error = model.saveWebCredential(
            domainInput: domainInput,
            username: username,
            password: password,
            keyName: keyName.isEmpty ? suggestedKey : keyName,
            title: title,
            authLevel: authLevel
        )
        if let error {
            inlineError = error
        } else {
            isPresented = false
        }
    }
}

// MARK: - Tab 1: 승인 (Approvals)

struct ApprovalInboxView: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @State private var proxyAuthReason = ""

    var body: some View {
        NavigationStack {
            List {
                if let banner = model.statusBanner {
                    Section {
                        StatusBannerView(banner: banner) {
                            model.dismissBanner()
                        }
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                Section {
                    connectionStatusStrip
                }

                proxyAuthSection

                if model.incomingApprovals.isEmpty {
                    Section {
                        VStack(spacing: 12) {
                            if model.isRefreshingApprovals {
                                ProgressView()
                                    .controlSize(.large)
                                Text("승인 요청을 불러오는 중…")
                                    .font(.headline)
                                Text("CloudKit에서 최신 보안 요청을 가져오고 있습니다.")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                            } else {
                                Image(systemName: "checkmark.shield")
                                    .font(.system(size: 42))
                                    .foregroundStyle(.indigo)
                                Text("대기 중인 승인 요청이 없습니다")
                                    .font(.headline)
                                Text("다른 기기의 대리인증과 시크릿 접근 요청을 이곳에서 승인할 수 있습니다.")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)

                                if !model.isDevicePaired && !model.cloudKitSyncEnabled {
                                    Button {
                                        model.selectedTab = .pairing
                                    } label: {
                                        Label("Mac 연결하기", systemImage: "qrcode")
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.indigo)
                                    .padding(.top, 4)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 24)
                    }
                } else {
                    Section("요청 목록") {
                        ForEach(model.incomingApprovals) { item in
                            ApprovalCardView(item: item) { action, newSecret in
                                model.respondToApproval(item, action: action, newSecret: newSecret)
                            }
                        }
                    }
                }
            }
            .navigationTitle("승인")
            .task {
                while !Task.isCancelled {
                    if model.cloudKitSyncEnabled {
                        model.refreshIncomingApprovals(manual: false)
                    }
                    try? await Task.sleep(for: .seconds(3))
                }
            }
            .refreshable {
                model.refreshIncomingApprovals(manual: true)
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        model.refreshIncomingApprovals(manual: true)
                    } label: {
                        Label("새로고침", systemImage: "arrow.clockwise")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        model.lock()
                    } label: {
                        Label("잠금", systemImage: "lock.fill")
                    }
                }
            }
        }
    }

    private var proxyAuthSection: some View {
        Section {
            switch model.proxyAuthState {
            case .waiting(_, let reason):
                ProgressView("다른 기기의 응답을 기다리는 중")
                Text(reason)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Button("요청 취소", role: .cancel) {
                    model.cancelProxyAuthRequest()
                }
            default:
                TextField("사유 (선택)", text: $proxyAuthReason, prompt: Text("예: 본인 확인 대리인증"))
                    .disabled(!model.cloudKitSyncEnabled)
                Button {
                    model.requestProxyAuthFromOtherDevice(reason: proxyAuthReason)
                } label: {
                    Label("Mac · 다른 기기에 대리인증 요청", systemImage: "person.2.badge.key.fill")
                }
                .disabled(!model.cloudKitSyncEnabled)
                if case let .approved(deviceName, at) = model.proxyAuthState {
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(deviceName)에서 승인 완료")
                                .font(.subheadline.weight(.semibold))
                            Text(at.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } icon: {
                        Image(systemName: "checkmark.shield.fill")
                            .foregroundStyle(.green)
                    }
                } else if case let .denied(reason) = model.proxyAuthState {
                    Label(reason, systemImage: "hand.raised.fill")
                        .font(.subheadline)
                } else if case let .failed(reason) = model.proxyAuthState {
                    Label(reason, systemImage: "exclamationmark.circle")
                        .font(.subheadline)
                }
            }
        } header: {
            Text("다른 기기에 대리인증 요청")
        } footer: {
            if !model.cloudKitSyncEnabled {
                Text("대리인증 요청을 보내려면 CloudKit 동기화를 켜세요.")
            }
        }
    }

    @ViewBuilder
    private var connectionStatusStrip: some View {
        if model.isDevicePaired {
            HStack(spacing: 10) {
                Image(systemName: "checkmark.shield.fill")
                    .foregroundStyle(.green)
                VStack(alignment: .leading, spacing: 2) {
                    Text("등록된 Mac · \(model.pairedMacName ?? "Mac")")
                        .font(.subheadline.weight(.semibold))
                    Text("실시간 원격 채널 준비 중")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 2)
        } else if model.cloudKitSyncEnabled {
            HStack(spacing: 10) {
                Image(systemName: "icloud.and.arrow.down.fill")
                    .foregroundStyle(.green)
                VStack(alignment: .leading, spacing: 2) {
                    Text("CloudKit 원격 승인 활성")
                        .font(.subheadline.weight(.semibold))
                    Text("동일 Apple 계정 Mac 요청을 실시간 수신합니다")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 2)
        } else {
            HStack(spacing: 10) {
                Image(systemName: "laptopcomputer.slash")
                    .foregroundStyle(.orange)
                Text("Mac과 아직 연결되지 않았습니다")
                    .font(.subheadline)
                Spacer()
                Button("Mac 연결하기") {
                    model.selectedTab = .pairing
                }
                .buttonStyle(.borderedProminent)
                .tint(.indigo)
                .controlSize(.small)
            }
            .padding(.vertical, 2)
        }
    }
}

private struct ApprovalCardView: View {
    let item: IncomingMacApproval
    let onRespond: (RemoteApprovalAction, String?) -> Void

    @State private var secretInput: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Target first: domain or keys
            VStack(alignment: .leading, spacing: 4) {
                if let domain = item.request.domain, !domain.isEmpty {
                    Label(domain, systemImage: "lock.shield.fill")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    if !item.request.keys.isEmpty {
                        Text(item.request.keys.joined(separator: ", "))
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                } else if !item.request.keys.isEmpty {
                    Text(item.request.keys.joined(separator: ", "))
                        .font(.headline.monospaced())
                } else {
                    Text(item.request.action.map(Self.displayLabel(forAction:)) ?? "승인 요청")
                        .font(.headline)
                }
            }

            // Action badge + caller + Mac name
            HStack(spacing: 6) {
                if let action = item.request.action, !action.isEmpty {
                    Label(Self.displayLabel(forAction: action), systemImage: Self.iconName(forAction: action))
                        .font(.caption2.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(.indigo.opacity(0.14), in: Capsule())
                        .foregroundStyle(.indigo)
                }

                Label(
                    item.request.requiredAuthLevel == .strict ? "엄격" : "기본",
                    systemImage: item.request.requiredAuthLevel == .strict ? "lock.fill" : "clock"
                )
                .font(.caption2.bold())
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(.orange.opacity(0.14), in: Capsule())
                .foregroundStyle(.orange)

                Spacer()

                Label(item.macName, systemImage: "laptopcomputer")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if let reason = item.request.reason, !reason.isEmpty {
                Label(reason, systemImage: "text.bubble")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let caller = item.request.callerProcess {
                Text("요청 앱: \(caller)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let cmd = item.request.commandSummary, cmd != item.request.reason {
                Text("명령: \(cmd)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let cwd = item.request.workingDirectory {
                Text("경로: \(cwd)")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }

            // Actions
            if item.request.action == "request_secret_entry" {
                VStack(alignment: .leading, spacing: 8) {
                    SecureField("Mac으로 안전하게 전달할 시크릿 값 입력", text: $secretInput)
                        .textFieldStyle(.roundedBorder)
                        .textContentType(.password)
                    HStack(spacing: 8) {
                        Button {
                            let value = secretInput
                            secretInput = ""
                            onRespond(.submitSecret, value)
                        } label: {
                            Label("Face ID로 암호화 전송", systemImage: "faceid")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.indigo)
                        .controlSize(.small)
                        .disabled(secretInput.isEmpty)

                        Button("거절", role: .destructive) {
                            onRespond(.deny, nil)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            } else {
                HStack(spacing: 8) {
                    Button {
                        onRespond(.approve, nil)
                    } label: {
                        Label(
                            item.request.action == "unlock_mac_vault" ? "Face ID로 잠금 해제" : "Face ID로 승인",
                            systemImage: "faceid"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.indigo)
                    .controlSize(.small)

                    if item.request.requiredAuthLevel == .standard &&
                        item.request.action != "unlock_mac_vault" && item.request.action != "proxy_auth" {
                        Button("5분간 허용") {
                            onRespond(.approveForSession, nil)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    Button("거절", role: .destructive) {
                        onRespond(.deny, nil)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                if item.macE2EEPublicKey != nil && item.request.wrappedDEKs.isEmpty {
                    HStack(spacing: 8) {
                        SecureField("새 시크릿 값 직접 전송...", text: $secretInput)
                            .textFieldStyle(.roundedBorder)
                            .textContentType(.password)
                        Button("안전 전송") {
                            let value = secretInput
                            secretInput = ""
                            onRespond(.submitSecret, value)
                        }
                        .buttonStyle(.bordered)
                        .disabled(secretInput.isEmpty)
                    }
                }
            }
        }
        .padding(.vertical, 6)
    }

    private static func iconName(forAction action: String) -> String {
        switch action {
        case "web-login":
            return "person.badge.key.fill"
        case "web-request":
            return "globe"
        case "run", "run_with_broker":
            return "terminal"
        case "request_secret_entry":
            return "key.viewfinder"
        case "unlock_mac_vault":
            return "lock.open.fill"
        case "proxy_auth":
            return "person.2.badge.key.fill"
        case "issue_lease":
            return "ticket.fill"
        case "create_sealed_drop":
            return "shippingbox.fill"
        case "mac_ui_app":
            return "macwindow.badge.plus"
        case "agent_tool":
            return "wrench.and.screwdriver.fill"
        default:
            return "key.fill"
        }
    }

    private static func displayLabel(forAction action: String) -> String {
        switch action {
        case "web-login": return "웹 로그인"
        case "web-request": return "웹 요청"
        case "run", "run_with_broker": return "명령 실행"
        case "request_secret_entry": return "새 시크릿 입력"
        case "unlock_mac_vault": return "Mac 보관함 잠금 해제"
        case "proxy_auth": return "다른 기기 대리인증"
        case "issue_lease": return "임대 발급"
        case "create_sealed_drop": return "1회 봉투 생성"
        case "mac_ui_app": return "Mac 앱 제어 승인"
        case "agent_tool": return "에이전트 도구 실행 승인"
        default: return action
        }
    }
}

// MARK: - Tab 2: Mac 연결 (Pairing)

struct PairingSettingsView: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @State private var showingScanner: Bool = false
    @State private var showingHelpSheet: Bool = false
    @State private var showingManualEntry: Bool = false
    @State private var showingAdvancedInfo: Bool = false
    @State private var showingDisconnectConfirm: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                if let banner = model.statusBanner {
                    Section {
                        StatusBannerView(banner: banner) {
                            model.dismissBanner()
                        }
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                // Status Hero Card
                Section {
                    statusHeroCard
                }

                // SAS Verification Card (when an invite has been scanned / pasted / opened via URL)
                if let sas = model.pairingSASCode, let invite = model.parsedInvite {
                    Section("6자리 코드 확인") {
                        VStack(spacing: 14) {
                            Text("Mac 화면의 6자리 코드와 일치하는지 확인하세요")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)

                            Text(sas)
                                .font(.system(size: 36, weight: .bold, design: .monospaced))
                                .tracking(5)
                                .padding(.horizontal, 20)
                                .padding(.vertical, 12)
                                .frame(maxWidth: .infinity)
                                .background(Color.indigo.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                            VStack(spacing: 3) {
                                Text("대상 Mac: \(invite.hostDisplayName)")
                                    .font(.subheadline.weight(.medium))
                                Text("만료 시각: \(invite.expiresAt, style: .time)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }

                            Button {
                                model.confirmPairingWithFaceID()
                            } label: {
                                Label("코드 일치 · Face ID로 연결 완료", systemImage: "faceid")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.indigo)
                            .controlSize(.large)

                            Button("취소", role: .cancel) {
                                model.clearPairingDraft()
                            }
                            .font(.footnote)
                        }
                        .padding(.vertical, 6)
                    }
                }

                // Manual Link Input (Collapsed)
                Section {
                    DisclosureGroup("초대 링크 직접 입력", isExpanded: $showingManualEntry) {
                        VStack(alignment: .leading, spacing: 10) {
                            TextField("kc-secret://pair#...", text: $model.pairingLinkInput)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .font(.callout.monospaced())

                            HStack {
                                Button("코드 확인하기") {
                                    model.previewPairingSAS()
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.indigo)
                                .controlSize(.small)
                                .disabled(model.pairingLinkInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                                if !model.pairingLinkInput.isEmpty || model.parsedInvite != nil {
                                    Spacer()
                                    Button("지우기", role: .destructive) {
                                        model.clearPairingDraft()
                                    }
                                    .font(.caption)
                                }
                            }
                        }
                        .padding(.top, 6)
                    }

                    if let errorMessage = model.pairingErrorMessage {
                        StatusBannerView(banner: StatusBannerMessage(kind: .error, text: errorMessage)) {
                            model.pairingErrorMessage = nil
                        }
                    }
                }

                // Apple Watch Companion Integration
                if model.watchSupported {
                    Section("Apple Watch 연동") {
                        LabeledContent("페어링 상태", value: model.watchPaired ? "연결됨" : "미연결")
                        LabeledContent("Watch 앱 설치", value: model.watchAppInstalled ? "설치됨" : "대기 중")
                        LabeledContent("실시간 통신", value: model.watchReachable ? "연결됨" : "백그라운드 대기")
                        if let summary = model.watchLastSyncSummary {
                            LabeledContent("최근 동기화", value: summary)
                                .font(.caption)
                        }
                        Button {
                            model.syncWithWatchNow()
                        } label: {
                            Label("Watch와 지금 동기화", systemImage: "applewatch.radiowaves.left.and.right")
                        }
                        .disabled(!model.watchPaired)
                    }
                }

                // Collapsed Advanced / Device Info
                Section {
                    DisclosureGroup("고급 / 기기 정보", isExpanded: $showingAdvancedInfo) {
                        LabeledContent("앱 버전", value: "v\(model.appVersionDisplay)")
                            .font(.caption.monospaced())
                        LabeledContent("기기 이름", value: model.pairedDeviceName)
                        LabeledContent(
                            "기기 보안 키",
                            value: model.deviceKeyProvider.usesSecureEnclave ? "하드웨어 보안 모듈 (P-256)" : "소프트웨어 키 (P-256)"
                        )
                        LabeledContent("기기 ID", value: model.deviceID.uuidString.prefix(8) + "…")
                            .font(.caption.monospaced())
                        if let dns = model.pairedHostDNS, !dns.isEmpty {
                            LabeledContent("등록된 호스트", value: dns)
                                .font(.caption.monospaced())
                        }
                        if let pairedAt = model.pairedAt {
                            LabeledContent("등록 시각", value: pairedAt.formatted(date: .abbreviated, time: .shortened))
                        }
                        if let pubB64 = try? model.deviceKeyProvider.publicKeyX963().base64EncodedString() {
                            HStack {
                                Text("기기 공개키: \(pubB64.prefix(20))…")
                                    .font(.caption2.monospaced())
                                Spacer()
                                Button("공개키 복사") {
                                    UIPasteboard.general.string = "\(model.deviceID.uuidString):\(pubB64)"
                                    model.setBanner(.info, "iOS 기기 ID + P-256 공개키를 복사했습니다. Mac 설정에 붙여넣으세요.")
                                }
                                .font(.caption)
                            }
                        }
                        Toggle("CloudKit E2EE 동기화 및 릴레이", isOn: $model.cloudKitSyncEnabled)
                        LabeledContent("푸시 알림 권한", value: model.pushAuthorizationStatus)
                        LabeledContent("APNs 등록 상태", value: model.apnsRegistrationStatus)
                            .font(.caption)
                        Button("푸시 알림 · CloudKit 구독 다시 등록") {
                            model.configurePushNotifications(promptUser: true)
                            model.setBanner(.info, "APNs 푸시 및 CloudKit 알림 구독을 다시 등록했습니다.")
                        }
                        Button("CloudKit 지금 동기화") {
                            model.syncVaultWithCloudKit()
                        }
                    }
                } footer: {
                    Text("kc-secret iOS v\(model.appVersionDisplay)")
                        .font(.caption2.monospaced())
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 8)
                }
            }
            .navigationTitle("Mac 연결")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showingHelpSheet = true
                    } label: {
                        Image(systemName: "questionmark.circle")
                    }
                    .accessibilityLabel("연결 도움말")
                }
            }
            .sheet(isPresented: $showingScanner) {
                QRCodeScannerSheet(
                    onScanned: { scanned in
                        model.applyPairingLink(scanned)
                    },
                    onPasteFromClipboard: {
                        model.pastePairingLinkFromClipboard()
                    }
                )
            }
            .sheet(isPresented: $showingHelpSheet) {
                IOSPairingHelpSheetView()
            }
            .confirmationDialog(
                "'\(model.pairedMacName ?? "Mac")' 연결을 해제할까요?",
                isPresented: $showingDisconnectConfirm,
                titleVisibility: .visible
            ) {
                Button("연결 해제", role: .destructive) {
                    model.disconnectPairedMac()
                }
                Button("취소", role: .cancel) {}
            } message: {
                Text("연결을 해제하면 이 기기에 저장된 Mac 등록 정보가 삭제되며, 다시 사용하려면 QR 코드로 재연결해야 합니다.")
            }
        }
    }

    @ViewBuilder
    private var statusHeroCard: some View {
        if model.isDevicePaired {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 12) {
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 34))
                        .foregroundStyle(.green)

                    VStack(alignment: .leading, spacing: 3) {
                        Text("\(model.pairedMacName ?? "Mac") 등록됨")
                            .font(.headline)
                        Text("이 기기에 로컬 등록됨 · 실시간 원격 승인은 Mac 연결 대기")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 10) {
                    Button {
                        showingScanner = true
                    } label: {
                        Label("재연결", systemImage: "qrcode.viewfinder")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)

                    Button(role: .destructive) {
                        showingDisconnectConfirm = true
                    } label: {
                        Label("연결 해제", systemImage: "xmark.circle")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(.vertical, 6)
        } else {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 12) {
                    Image(systemName: "iphone.and.arrow.forward")
                        .font(.system(size: 32))
                        .foregroundStyle(.indigo)

                    VStack(alignment: .leading, spacing: 3) {
                        Text("Mac과 연결되지 않았습니다")
                            .font(.headline)
                        Text("Mac의 kc-secret 설정에서 QR 코드를 스캔하거나 초대 링크를 붙여넣으세요.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                VStack(spacing: 8) {
                    Button {
                        showingScanner = true
                    } label: {
                        Label("QR 코드 스캔", systemImage: "qrcode.viewfinder")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.indigo)
                    .controlSize(.large)

                    Button {
                        model.pastePairingLinkFromClipboard()
                    } label: {
                        Label("클립보드에서 초대 링크 붙여넣기", systemImage: "doc.on.clipboard")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                }
            }
            .padding(.vertical, 6)
        }
    }
}

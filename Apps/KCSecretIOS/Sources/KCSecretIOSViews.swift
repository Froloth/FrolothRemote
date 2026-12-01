import KcSecretDomain
import KcSecretProtocol
import SwiftUI

struct LockScreenView: View {
    @ObservedObject var model: KCSecretIOSAppModel

    var body: some View {
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: "faceid")
                .font(.system(size: 56))
                .foregroundStyle(.tint)
            Text("kc-secret")
                .font(.largeTitle.bold())
            Text("Unlock with Face ID or device passcode to manage your encrypted Vault and approve Mac requests.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            Button("Unlock with Face ID") {
                model.unlock()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)

            if let banner = model.statusBanner {
                Text(banner)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding()
    }
}

struct ApprovalInboxView: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @State private var secretInput: String = ""

    var body: some View {
        NavigationStack {
            List {
                if let banner = model.statusBanner {
                    Section {
                        Text(banner).font(.caption).foregroundStyle(.secondary)
                    }
                }

                if model.incomingApprovals.isEmpty {
                    ContentUnavailableView(
                        "No Pending Mac Requests",
                        systemImage: "checkmark.shield",
                        description: Text("When an agent or CLI on your Mac requests a secret while locked or with --remote, it appears here for one-tap Face ID approval.")
                    )
                } else {
                    ForEach(model.incomingApprovals) { item in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Label(item.macName, systemImage: "laptopcomputer")
                                    .font(.caption.bold())
                                    .foregroundStyle(.secondary)
                                Spacer()
                                if let action = item.request.action, !action.isEmpty {
                                    Label(action, systemImage: Self.iconName(forAction: action))
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(.blue.opacity(0.15), in: Capsule())
                                        .foregroundStyle(.blue)
                                }
                                Text(item.request.requiredAuthLevel.rawValue.uppercased())
                                    .font(.caption2.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(.orange.opacity(0.15), in: Capsule())
                            }

                            Text(item.request.keys.joined(separator: ", "))
                                .font(.headline.monospaced())

                            if let domain = item.request.domain, !domain.isEmpty {
                                Label("Domain: \(domain)", systemImage: "lock.shield.fill")
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.primary)
                            }

                            if let reason = item.request.reason, !reason.isEmpty {
                                Label(reason, systemImage: "text.bubble")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }

                            if let caller = item.request.callerProcess {
                                Text("Caller: \(caller)").font(.caption).foregroundStyle(.secondary)
                            }
                            if let cmd = item.request.commandSummary {
                                Text("Command: \(cmd)").font(.caption).foregroundStyle(.secondary)
                            }
                            if let cwd = item.request.workingDirectory {
                                Text("Path: \(cwd)").font(.caption2).foregroundStyle(.tertiary)
                            }

                            HStack(spacing: 8) {
                                Button("Face ID로 승인") {
                                    model.respondToApproval(item, action: .approve)
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)

                                if item.request.requiredAuthLevel == .standard {
                                    Button("5분간 허용") {
                                        model.respondToApproval(item, action: .approveForSession)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }

                                Button("거절", role: .destructive) {
                                    model.respondToApproval(item, action: .deny)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }

                            if item.macE2EEPublicKey != nil {
                                HStack {
                                    SecureField("Or send new secret E2EE...", text: $secretInput)
                                        .textFieldStyle(.roundedBorder)
                                    Button("Send E2EE") {
                                        model.respondToApproval(item, action: .submitSecret, newSecret: secretInput)
                                        secretInput = ""
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(secretInput.isEmpty)
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .navigationTitle("Approvals")
            .toolbar {
                Button("Lock") { model.lock() }
            }
        }
    }

    private static func iconName(forAction action: String) -> String {
        switch action {
        case "web-login":
            return "person.badge.key.fill"
        case "web-request":
            return "globe"
        case "run":
            return "terminal"
        default:
            return "key.fill"
        }
    }
}

struct IOSVaultView: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @State private var showingAddSheet = false
    @State private var showingWebCredentialSheet = false
    @State private var title = ""
    @State private var envKey = ""
    @State private var secretValue = ""
    @State private var domain = ""
    @State private var username = ""
    @State private var tags = ""
    @State private var notes = ""
    @State private var authLevel: SecretAuthLevel = .standard
    @State private var oneTime = false

    var body: some View {
        NavigationStack {
            List {
                if let banner = model.statusBanner {
                    Section {
                        Text(banner).font(.caption).foregroundStyle(.secondary)
                    }
                }

                Section {
                    Button {
                        showingWebCredentialSheet = true
                    } label: {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("웹 자격 증명 1회 등록 (iCloud 암호 AutoFill)")
                                    .font(.subheadline.weight(.semibold))
                                Text("Passwords.app에서 자동 완성해 도메인 바인딩으로 저장")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "key.icloud.fill")
                                .foregroundStyle(.tint)
                        }
                    }
                }

                if !model.allTags.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack {
                            Button("All") { model.selectedTag = nil }
                                .buttonStyle(.bordered)
                            ForEach(model.allTags, id: \.self) { tag in
                                Button(tag) { model.selectedTag = tag }
                                    .buttonStyle(.bordered)
                            }
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                }

                ForEach(model.filteredRecords, id: \.id) { record in
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(record.title).font(.headline)
                            Text("\(record.envKey ?? "-") · \(record.maskedPreview)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            if let boundDomain = record.domain, !boundDomain.isEmpty {
                                HStack(spacing: 6) {
                                    Label(boundDomain, systemImage: "globe")
                                    if let user = record.username, !user.isEmpty {
                                        Text("· \(user)")
                                    }
                                }
                                .font(.caption2)
                                .foregroundStyle(.blue)
                            }
                        }
                        Spacer()
                        Button {
                            model.copySecretWithAutoClear(record)
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                        .buttonStyle(.borderless)
                    }
                }
                .onDelete { offsets in
                    for idx in offsets {
                        model.deleteRecord(model.filteredRecords[idx])
                    }
                }
            }
            .searchable(text: $model.searchText, prompt: "Search secrets, domains, or tags")
            .navigationTitle("Vault")
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        showingWebCredentialSheet = true
                    } label: {
                        Image(systemName: "key.icloud")
                    }
                    .accessibilityLabel("Register Web Credential with iCloud Passwords")

                    Button {
                        showingAddSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("Add Secret")
                }
            }
            .sheet(isPresented: $showingWebCredentialSheet) {
                WebCredentialRegistrationSheet(model: model, isPresented: $showingWebCredentialSheet)
            }
            .sheet(isPresented: $showingAddSheet) {
                NavigationStack {
                    Form {
                        TextField("Title", text: $title)
                        TextField("Env Key (e.g. OPENAI_API_KEY)", text: $envKey)
                            .textInputAutocapitalization(.characters)
                        SecureField("Secret Value", text: $secretValue)
                        TextField("Bound Domain (optional, e.g. news.hada.io)", text: $domain)
                            .textContentType(.URL)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Username (optional)", text: $username)
                            .textContentType(.username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Tags (comma-separated)", text: $tags)
                        TextField("Notes", text: $notes)
                        Picker("Auth Policy", selection: $authLevel) {
                            Text("Standard (5m cache)").tag(SecretAuthLevel.standard)
                            Text("Strict (always Face ID)").tag(SecretAuthLevel.strict)
                        }
                        Toggle("One-Time", isOn: $oneTime)
                    }
                    .navigationTitle("New Secret")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showingAddSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Save") {
                                model.saveSecret(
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
                                title = ""; envKey = ""; secretValue = ""; domain = ""; username = ""; tags = ""; notes = ""
                                showingAddSheet = false
                            }
                            .disabled(secretValue.isEmpty || (title.isEmpty && envKey.isEmpty))
                        }
                    }
                }
            }
        }
    }
}

struct WebCredentialRegistrationSheet: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @Binding var isPresented: Bool

    @State private var domainInput: String = ""
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var keyName: String = ""
    @State private var title: String = ""
    @State private var authLevel: SecretAuthLevel = .standard

    private var suggestedKey: String {
        WebDomainPolicy.suggestedPasswordKeyName(for: domainInput)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Website Domain (예: news.hada.io)", text: $domainInput)
                        .textContentType(.URL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onChange(of: domainInput) { _, newValue in
                            if keyName.isEmpty || keyName.hasSuffix("_PASSWORD") {
                                keyName = WebDomainPolicy.suggestedPasswordKeyName(for: newValue)
                            }
                        }

                    TextField("Username / ID", text: $username)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    SecureField("Password (iCloud 암호 자동 완성)", text: $password)
                        .textContentType(.password)
                } header: {
                    Text("iCloud 암호 (Passwords.app) AutoFill")
                } footer: {
                    Text("키보드 상단의 iCloud 암호 자동 완성으로 비밀번호를 타이핑 없이 바로 채울 수 있습니다. 저장된 자격 증명은 지정한 도메인 요청에만 사용됩니다.")
                }

                Section("Vault 바인딩 설정") {
                    TextField("Vault Key Name (예: GEEKNEWS_PASSWORD)", text: $keyName)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                    TextField("표시 이름 (선택)", text: $title)
                    Picker("승인 정책", selection: $authLevel) {
                        Text("Standard (5분 캐시)").tag(SecretAuthLevel.standard)
                        Text("Strict (매번 Face ID)").tag(SecretAuthLevel.strict)
                    }
                }
            }
            .navigationTitle("웹 자격 증명 등록")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("취소") { isPresented = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Vault에 저장") {
                        let ok = model.saveWebCredential(
                            domainInput: domainInput,
                            username: username,
                            password: password,
                            keyName: keyName.isEmpty ? suggestedKey : keyName,
                            title: title,
                            authLevel: authLevel
                        )
                        if ok {
                            isPresented = false
                        }
                    }
                    .disabled(domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty)
                }
            }
        }
    }
}

struct PairingSettingsView: View {
    @ObservedObject var model: KCSecretIOSAppModel

    var body: some View {
        NavigationStack {
            Form {
                Section("Swiftail In-Process Tailnet") {
                    LabeledContent("Status", value: model.swiftailStatusText)
                    LabeledContent("Device Key", value: model.deviceKeyProvider.usesSecureEnclave ? "Secure Enclave P-256" : "Software P-256")
                }

                Section("Pair with Mac (QR / Link + 6-Digit SAS)") {
                    TextField("Paste kc-secret://pair#... link", text: $model.pairingLinkInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Verify & Generate 6-Digit SAS") {
                        model.previewPairingSAS()
                    }
                    .disabled(model.pairingLinkInput.isEmpty)

                    if let sas = model.pairingSASCode {
                        LabeledContent("6-Digit SAS Code", value: sas)
                            .font(.headline.monospaced())
                    }
                }

                Section("Optional CloudKit E2EE Sync") {
                    Toggle("Enable CloudKit Private DB E2EE Sync", isOn: $model.cloudKitSyncEnabled)
                    Text("Disabled by default in OSS builds. When enabled with your Apple Developer account, only AES-256-GCM ciphertext envelopes are synced.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Pairing & Settings")
        }
    }
}

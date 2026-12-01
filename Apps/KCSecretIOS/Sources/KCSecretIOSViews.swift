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
                                Text(item.request.requiredAuthLevel.rawValue.uppercased())
                                    .font(.caption2.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(.orange.opacity(0.15), in: Capsule())
                            }

                            Text(item.request.keys.joined(separator: ", "))
                                .font(.headline.monospaced())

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
}

struct IOSVaultView: View {
    @ObservedObject var model: KCSecretIOSAppModel
    @State private var showingAddSheet = false
    @State private var title = ""
    @State private var envKey = ""
    @State private var secretValue = ""
    @State private var tags = ""
    @State private var notes = ""
    @State private var authLevel: SecretAuthLevel = .standard
    @State private var oneTime = false

    var body: some View {
        NavigationStack {
            List {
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
            .searchable(text: $model.searchText, prompt: "Search secrets or tags")
            .navigationTitle("Vault")
            .toolbar {
                Button {
                    showingAddSheet = true
                } label: {
                    Image(systemName: "plus")
                }
            }
            .sheet(isPresented: $showingAddSheet) {
                NavigationStack {
                    Form {
                        TextField("Title", text: $title)
                        TextField("Env Key (e.g. OPENAI_API_KEY)", text: $envKey)
                            .textInputAutocapitalization(.characters)
                        SecureField("Secret Value", text: $secretValue)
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
                                    tagsRaw: tags,
                                    notes: notes,
                                    authLevel: authLevel,
                                    oneTime: oneTime
                                )
                                title = ""; envKey = ""; secretValue = ""; tags = ""; notes = ""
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

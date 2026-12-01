import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import SwiftUI

struct VaultAndSettingsView: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var selectedTab: Int = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            VaultManagerTab(model: model)
                .tabItem { Label("Vault", systemImage: "key.fill") }
                .tag(0)

            AuditLogTab(model: model)
                .tabItem { Label("Audit Log", systemImage: "list.bullet.rectangle") }
                .tag(1)

            SettingsTab(model: model)
                .tabItem { Label("Settings & Swiftail", systemImage: "gearshape.fill") }
                .tag(2)
        }
        .padding(16)
    }
}

private struct VaultManagerTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var title: String = ""
    @State private var envKey: String = ""
    @State private var secretValue: String = ""
    @State private var tags: String = ""
    @State private var notes: String = ""
    @State private var authLevel: SecretAuthLevel = .standard
    @State private var oneTime: Bool = false
    @State private var ttlMinutes: String = ""

    var body: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 8) {
                TextField("Search Vault...", text: $model.searchText)
                    .textFieldStyle(.roundedBorder)

                List(model.filteredRecords, id: \.id) { record in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(record.title).font(.headline)
                            Text("\(record.envKey ?? "-") · \(record.maskedPreview)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            if !record.tags.isEmpty {
                                Text(record.tags.joined(separator: ", "))
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        Spacer()
                        Button("Copy") { model.copySecretWithAutoClear(record) }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        Button(role: .destructive) {
                            model.deleteRecord(record)
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 2)
                }
            }
            .frame(minWidth: 280)

            Form {
                Section("Add / Update Secret") {
                    TextField("Title", text: $title)
                    TextField("Env Key (e.g. OPENAI_API_KEY)", text: $envKey)
                    SecureField("Secret Value", text: $secretValue)
                    TextField("Tags (comma-separated)", text: $tags)
                    TextField("Notes", text: $notes)
                    Picker("Auth Policy", selection: $authLevel) {
                        Text("Standard (5m session cache)").tag(SecretAuthLevel.standard)
                        Text("Strict (always prompt)").tag(SecretAuthLevel.strict)
                    }
                    Toggle("One-Time (delete after first run)", isOn: $oneTime)
                    TextField("TTL (minutes, optional)", text: $ttlMinutes)
                    Button("Save to Encrypted Vault") {
                        model.saveSecret(
                            title: title.isEmpty ? envKey : title,
                            envKey: envKey,
                            secretValue: secretValue,
                            tagsRaw: tags,
                            notes: notes,
                            authLevel: authLevel,
                            oneTime: oneTime,
                            ttlMinutes: Int(ttlMinutes)
                        )
                        secretValue = ""
                    }
                    .disabled(secretValue.isEmpty || (title.isEmpty && envKey.isEmpty))
                }
            }
            .formStyle(.grouped)
            .frame(minWidth: 320)
        }
    }
}

private struct AuditLogTab: View {
    @ObservedObject var model: KCSecretMacAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Recent Activity (Zero-Secret Audit Log)")
                    .font(.headline)
                Spacer()
                Button("Refresh") { model.refresh() }
            }

            List(model.auditEntries) { entry in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(entry.action) — \(entry.keys.joined(separator: ", "))")
                            .font(.callout.weight(.medium))
                        Text("Caller: \(entry.callerProcess) · Outcome: \(entry.outcome.rawValue)\(entry.authMethod.map { " (\($0.rawValue))" } ?? "")")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(entry.timestamp, style: .time)
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
        }
    }
}

private struct SettingsTab: View {
    @ObservedObject var model: KCSecretMacAppModel

    var body: some View {
        Form {
            Section("Security & Approval Policy") {
                Toggle("Allow Remote iPhone Unlock (Face ID / Passkey)", isOn: $model.settings.allowRemoteIOSUnlock)
                    .onChange(of: model.settings.allowRemoteIOSUnlock) { _, _ in model.updateRemoteSettings() }

                Toggle("Allow Remote macOS System Password Fallback (Default OFF)", isOn: $model.settings.allowRemoteSystemPasswordFallback)
                    .onChange(of: model.settings.allowRemoteSystemPasswordFallback) { _, _ in model.updateRemoteSettings() }

                Text("Remote system password fallback is OFF by default. When enabled in Phase 3, E2EE + exponential backoff + 5-failure 15-minute lockout are enforced.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("Swiftail In-Process Tailnet Transport") {
                LabeledContent("State", value: model.swiftailSnapshot.state.rawValue)
                if let fqdn = model.swiftailSnapshot.fqdn {
                    LabeledContent("MagicDNS FQDN", value: fqdn)
                }
                if let loginURL = model.swiftailSnapshot.loginURL {
                    Link("Sign in to Tailnet", destination: loginURL)
                }
                Button(model.swiftailSnapshot.state == .stopped || model.swiftailSnapshot.state == .failed ? "Start Swiftail Node" : "Stop Swiftail Node") {
                    model.toggleSwiftail()
                }
            }

            Section("Registered Passkeys (WebAuthn ES256)") {
                if model.passkeys.isEmpty {
                    Text("No Passkeys registered yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(model.passkeys, id: \.credentialID) { pk in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(pk.label).font(.callout.weight(.medium))
                                Text("RP: \(pk.rpID) · signCount: \(pk.signCount)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button(role: .destructive) {
                                model.deletePasskey(pk)
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            }

            Section("iPhone Pairing (Phase 4)") {
                if let qr = model.pairingQRImage {
                    Image(decorative: qr, scale: 1.0)
                        .interpolation(.none)
                        .resizable()
                        .frame(width: 160, height: 160)
                } else {
                    Text("Start the Swiftail node to generate a QR pairing invite for KCSecretIOS.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
    }
}

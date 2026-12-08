import KcSecretDomain
import RFBKit
import SwiftUI

/// Add / edit sheet for a saved Mac. Passwords are written only to the Keychain; a vault key
/// binding stores just the key name in the profile.
struct RemoteHostEditorSheet: View {
    private enum CredentialSource: String, CaseIterable, Identifiable {
        case keychain
        case vault

        var id: String { rawValue }

        var label: String {
            switch self {
            case .keychain: return "Keychain"
            case .vault: return "Vault Key"
            }
        }
    }

    @Environment(\.dismiss) private var dismiss

    let model: RemoteHostListModel
    private let existingProfile: RemoteHostProfile?
    private let hasStoredPassword: Bool

    @State private var name: String
    @State private var host: String
    @State private var portText: String
    @State private var authKind: RemoteAuthKind
    @State private var username: String
    @State private var credentialSource: CredentialSource
    @State private var password = ""
    @State private var showPassword = false
    @State private var vaultKeyName: String
    @State private var trustRequirement: RemoteTrustRequirement
    @State private var requireTailscalePeer: Bool
    @State private var probeState: RemoteProbeState?
    @State private var probeTask: Task<Void, Never>?

    init(model: RemoteHostListModel, profile: RemoteHostProfile?) {
        self.model = model
        self.existingProfile = profile
        self.hasStoredPassword = profile.map(model.hasStoredCredential) ?? false
        _name = State(initialValue: profile?.name ?? "")
        _host = State(initialValue: profile?.host ?? "")
        _portText = State(initialValue: String(profile?.port ?? RemoteHostProfile.defaultPort))
        _authKind = State(initialValue: profile?.authKind ?? .appleAccountARD)
        _username = State(initialValue: profile?.username ?? "")
        _credentialSource = State(initialValue: (profile?.vaultKeyName?.isEmpty == false) ? .vault : .keychain)
        _vaultKeyName = State(initialValue: profile?.vaultKeyName ?? "")
        _trustRequirement = State(initialValue: profile?.trustRequirement ?? .strictAppleARD)
        _requireTailscalePeer = State(initialValue: profile?.requireTailscalePeer ?? true)
    }

    // MARK: Validation

    private var trimmedHost: String { host.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedVaultKey: String { vaultKeyName.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var parsedPort: UInt16? {
        guard let port = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)), port > 0 else { return nil }
        return port
    }

    private var isTailscaleHost: Bool { RemoteHostAddressClassifier.isTailscaleHost(trimmedHost) }

    /// The auth method the client would request must be allowed by the selected trust policy,
    /// otherwise `RFBClient` fails closed on every connect.
    private var authConflictMessage: String? {
        let requested: RFBSecurityType
        switch authKind {
        case .appleAccountARD: requested = .appleDH
        case .vncPassword: requested = .vncAuthentication
        case .none: requested = .none
        }
        guard !trustRequirement.rfbTrustPolicy.permits(requested) else { return nil }
        return "\(authKind.displayName) is not allowed by \"\(trustRequirement.displayName)\". Choose a matching trust policy."
    }

    private var validationMessage: String? {
        if trimmedHost.isEmpty { return "Enter a host." }
        if parsedPort == nil { return "Port must be between 1 and 65535." }
        if authKind.requiresUsername, username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter the macOS user name."
        }
        if authKind.requiresPassword, credentialSource == .vault, trimmedVaultKey.isEmpty {
            return "Enter a vault key name."
        }
        return authConflictMessage
    }

    // MARK: Body

    var body: some View {
        NavigationStack {
            Form {
                connectionSection
                securitySection
                authenticationSection
                probeSection
                if let message = validationMessage {
                    Section {
                        Label(message, systemImage: "exclamationmark.circle")
                            .foregroundStyle(.orange)
                    }
                }
            }
            .navigationTitle(existingProfile == nil ? "New Mac" : "Edit Mac")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                        .disabled(validationMessage != nil)
                }
            }
            .onDisappear { probeTask?.cancel() }
        }
    }

    private var connectionSection: some View {
        Section("Connection") {
            TextField("Name (e.g. Mac Studio)", text: $name)
            TextField("Host (Tailscale IP or MagicDNS)", text: $host)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .textContentType(.URL)
            LabeledContent("Port") {
                TextField("5900", text: $portText)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
            }
        }
    }

    private var securitySection: some View {
        Section {
            Toggle("Require Tailscale", isOn: $requireTailscalePeer)
            Picker("Trust Policy", selection: $trustRequirement) {
                ForEach(RemoteTrustRequirement.allCases) { requirement in
                    Text(requirement.displayName).tag(requirement)
                }
            }
        } header: {
            Text("Security")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text(trustRequirement.helperText)
                if requireTailscalePeer && !trimmedHost.isEmpty && !isTailscaleHost {
                    Text("This host is not a Tailscale address (100.64.0.0/10, fd7a:115c:a1e0::/48, *.ts.net). Connections will be blocked.")
                        .foregroundStyle(.red)
                } else if !requireTailscalePeer {
                    Text("Connections may leave your tailnet. Use only on a network you trust.")
                }
            }
        }
    }

    private var authenticationSection: some View {
        Section {
            Picker("Auth Method", selection: $authKind) {
                ForEach(RemoteAuthKind.allCases) { kind in
                    Text(kind.displayName).tag(kind)
                }
            }

            if authKind.requiresUsername {
                TextField("macOS User Name", text: $username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textContentType(.username)
            }

            if authKind.requiresPassword {
                Picker("Password Source", selection: $credentialSource) {
                    ForEach(CredentialSource.allCases) { source in
                        Text(source.label).tag(source)
                    }
                }
                .pickerStyle(.segmented)

                switch credentialSource {
                case .keychain:
                    passwordField
                case .vault:
                    vaultKeyField
                }
            }
        } header: {
            Text("Authentication")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text(authKind.helperText)
                if authKind.requiresPassword {
                    switch credentialSource {
                    case .keychain:
                        Text("Stored only in this device's Keychain. Never synced or written to disk in plain text.")
                    case .vault:
                        Text("Read from the unlocked vault when you connect. Strict items ask for Face ID each time.")
                    }
                }
            }
        }
    }

    private var passwordField: some View {
        HStack {
            Group {
                let prompt = hasStoredPassword ? "Saved — leave blank to keep" : "Password"
                if showPassword {
                    TextField(prompt, text: $password)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } else {
                    SecureField(prompt, text: $password)
                }
            }
            .textContentType(.password)
            Button {
                showPassword.toggle()
            } label: {
                Image(systemName: showPassword ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(showPassword ? "Hide password" : "Show password")
        }
    }

    @ViewBuilder
    private var vaultKeyField: some View {
        let candidates = model.vaultKeyCandidates
        HStack {
            TextField("Vault key name", text: $vaultKeyName)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            if !candidates.isEmpty {
                Menu {
                    ForEach(candidates, id: \.self) { candidate in
                        Button(candidate) { vaultKeyName = candidate }
                    }
                } label: {
                    Image(systemName: "list.bullet")
                }
                .accessibilityLabel("Choose vault key")
            }
        }
        if !trimmedVaultKey.isEmpty, !candidates.isEmpty, !candidates.contains(trimmedVaultKey) {
            Label("No vault item with this name yet.", systemImage: "questionmark.circle")
                .font(.caption)
                .foregroundStyle(.orange)
        }
    }

    private var probeSection: some View {
        Section {
            Button {
                runProbe()
            } label: {
                HStack {
                    Label("Test Connection (Probe)", systemImage: "antenna.radiowaves.left.and.right")
                    Spacer()
                    if probeState == .running {
                        ProgressView()
                    }
                }
            }
            .disabled(trimmedHost.isEmpty || parsedPort == nil || probeState == .running)

            switch probeState {
            case let .succeeded(result):
                RemoteProbeResultView(result: result)
            case let .failed(message):
                Label(message, systemImage: "xmark.octagon.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            case .running, nil:
                EmptyView()
            }
        } footer: {
            Text("Reads the RFB banner and offered security types. No credentials are sent.")
        }
    }

    // MARK: Actions

    private func runProbe() {
        guard let port = parsedPort else { return }
        let host = trimmedHost
        probeState = .running
        probeTask?.cancel()
        probeTask = Task {
            let state = await RemoteHostListModel.runProbe(host: host, port: port)
            guard !Task.isCancelled else { return }
            probeState = state
            if let existing = existingProfile, case let .succeeded(result) = state,
               existing.host == host, existing.port == port {
                try? model.registry.recordProbe(
                    id: existing.id,
                    banner: result.protocolBanner,
                    securityTypes: result.offeredSecurityTypes
                )
                model.reload()
            }
        }
    }

    private func save() {
        guard let port = parsedPort else { return }
        let usesVault = authKind.requiresPassword && credentialSource == .vault
        var probeBanner = existingProfile?.lastProbeBanner
        var probeTypes = existingProfile?.lastProbeSecurityTypes
        if case let .succeeded(result) = probeState {
            probeBanner = result.protocolBanner
            probeTypes = result.offeredSecurityTypes
        }

        let profile = RemoteHostProfile(
            id: existingProfile?.id ?? UUID(),
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            host: trimmedHost,
            port: port,
            authKind: authKind,
            username: authKind.requiresUsername ? username.trimmingCharacters(in: .whitespacesAndNewlines) : "",
            trustRequirement: trustRequirement,
            requireTailscalePeer: requireTailscalePeer,
            vaultKeyName: usesVault ? trimmedVaultKey : nil,
            lastConnectedAt: existingProfile?.lastConnectedAt,
            lastProbeBanner: probeBanner,
            lastProbeSecurityTypes: probeTypes
        )

        let credential: RemoteCredentialChange
        if !authKind.requiresPassword || usesVault {
            credential = .clear
        } else if password.isEmpty {
            credential = .keep
        } else {
            credential = .set(password)
        }

        if model.save(profile: profile, credential: credential) {
            password = ""
            dismiss()
        }
    }
}

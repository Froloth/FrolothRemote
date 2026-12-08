import KcSecretAppCore
import KcSecretDomain
import RFBKit
import SwiftUI

/// Remote Control tab: saved Macs with trust badges, probe status, edit, and fullscreen connect.
struct RemoteHostListView: View {
    @State private var model: RemoteHostListModel
    @State private var isAddingHost = false
    @State private var editingProfile: RemoteHostProfile?
    @State private var activeSessionProfile: RemoteHostProfile?
    @State private var pendingDeletion: RemoteHostProfile?

    init(vault: VaultSession?) {
        _model = State(initialValue: RemoteHostListModel(vault: vault))
    }

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("원격 제어")
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            isAddingHost = true
                        } label: {
                            Label("Add Mac", systemImage: "plus")
                        }
                    }
                }
                .refreshable { model.reload() }
                .task { model.reload() }
                .sheet(isPresented: $isAddingHost) {
                    RemoteHostEditorSheet(model: model, profile: nil)
                }
                .sheet(item: $editingProfile) { profile in
                    RemoteHostEditorSheet(model: model, profile: profile)
                }
                .fullScreenCover(item: $activeSessionProfile) { profile in
                    VNCSessionView(
                        profile: profile,
                        passwordProvider: { try await model.resolvePassword(for: $0) },
                        onConnected: { model.markConnected($0) },
                        onClose: { activeSessionProfile = nil }
                    )
                }
                .confirmationDialog(
                    "Delete \(pendingDeletion?.displayTitle ?? "Mac")?",
                    isPresented: Binding(
                        get: { pendingDeletion != nil },
                        set: { if !$0 { pendingDeletion = nil } }
                    ),
                    titleVisibility: .visible,
                    presenting: pendingDeletion
                ) { profile in
                    Button("Delete", role: .destructive) { model.delete(profile) }
                } message: { _ in
                    Text("The saved host and its Keychain password are removed from this device.")
                }
        }
    }

    @ViewBuilder
    private var content: some View {
        if model.profiles.isEmpty {
            ContentUnavailableView {
                Label("No Saved Macs", systemImage: "desktopcomputer")
            } description: {
                if let error = model.lastErrorMessage {
                    Text(error)
                } else {
                    Text("Add your Mac's Tailscale IP or MagicDNS name to connect to macOS Screen Sharing.")
                }
            } actions: {
                Button("Add Mac") { isAddingHost = true }
                    .buttonStyle(.borderedProminent)
            }
        } else {
            List {
                if let error = model.lastErrorMessage {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                }

                Section("Saved Macs") {
                    ForEach(model.profiles) { profile in
                        RemoteHostRow(
                            profile: profile,
                            hasStoredCredential: model.hasStoredCredential(profile),
                            probeState: model.probeStates[profile.id],
                            onProbe: { Task { await model.probe(profile) } },
                            onEdit: { editingProfile = profile },
                            onConnect: { activeSessionProfile = profile }
                        )
                        .swipeActions(edge: .trailing) {
                            Button("Delete", systemImage: "trash", role: .destructive) {
                                pendingDeletion = profile
                            }
                            Button("Edit", systemImage: "pencil") { editingProfile = profile }
                                .tint(.gray)
                        }
                        .swipeActions(edge: .leading) {
                            Button("Probe", systemImage: "antenna.radiowaves.left.and.right") {
                                Task { await model.probe(profile) }
                            }
                            .tint(.blue)
                        }
                        .contextMenu {
                            Button("Connect", systemImage: "play.display") { activeSessionProfile = profile }
                            Button("Probe", systemImage: "antenna.radiowaves.left.and.right") {
                                Task { await model.probe(profile) }
                            }
                            Button("Edit", systemImage: "pencil") { editingProfile = profile }
                            Divider()
                            Button("Delete", systemImage: "trash", role: .destructive) {
                                pendingDeletion = profile
                            }
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Row

private struct RemoteHostRow: View {
    let profile: RemoteHostProfile
    let hasStoredCredential: Bool
    let probeState: RemoteProbeState?
    let onProbe: () -> Void
    let onEdit: () -> Void
    let onConnect: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "desktopcomputer")
                    .font(.title2)
                    .foregroundStyle(.tint)
                    .frame(width: 32)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 4) {
                    Text(profile.displayTitle)
                        .font(.headline)
                    Text(profile.endpointSummary)
                        .font(.subheadline.monospaced())
                        .foregroundStyle(.secondary)
                    RemoteTrustBadges(profile: profile)
                    Text(credentialSummary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer(minLength: 8)

                Menu {
                    Button("Probe", systemImage: "antenna.radiowaves.left.and.right", action: onProbe)
                    Button("Edit", systemImage: "pencil", action: onEdit)
                } label: {
                    Image(systemName: "ellipsis.circle")
                        .font(.title3)
                }
                .accessibilityLabel("More actions for \(profile.displayTitle)")

                Button("Connect", action: onConnect)
                    .buttonStyle(.borderedProminent)
            }
            .buttonStyle(.borderless)

            probeSummary
        }
        .padding(.vertical, 4)
    }

    private var credentialSummary: String {
        var parts = [profile.authKind.displayName]
        if !profile.username.isEmpty { parts.append(profile.username) }
        if let key = profile.vaultKeyName, !key.isEmpty {
            parts.append("Vault: \(key)")
        } else if profile.authKind.requiresPassword {
            parts.append(hasStoredCredential ? "Keychain" : "No password saved")
        }
        if let last = profile.lastConnectedAt {
            parts.append("Last connected \(last.formatted(date: .abbreviated, time: .shortened))")
        }
        return parts.joined(separator: " · ")
    }

    @ViewBuilder
    private var probeSummary: some View {
        switch probeState {
        case .running:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Probing \(profile.endpointSummary)…")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        case let .succeeded(result):
            RemoteProbeResultView(result: result)
        case let .failed(message):
            Label(message, systemImage: "xmark.octagon.fill")
                .font(.caption)
                .foregroundStyle(.red)
        case nil:
            if let banner = profile.lastProbeBanner {
                Label {
                    Text("Last probe: \(banner) · \(RemoteSecurityTypeName.list(profile.lastProbeSecurityTypes ?? []))")
                } icon: {
                    Image(systemName: "clock.arrow.circlepath")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
    }
}

// MARK: - Shared components

/// Tailscale and authentication trust badges for a profile.
struct RemoteTrustBadges: View {
    let profile: RemoteHostProfile

    var body: some View {
        HStack(spacing: 6) {
            if profile.isTailscaleHost {
                RemoteBadge(text: "Tailscale", systemImage: "network.badge.shield.half.filled", tint: .green)
            } else if profile.requireTailscalePeer {
                RemoteBadge(text: "Not Tailscale · Blocked", systemImage: "network.slash", tint: .red)
            } else {
                RemoteBadge(text: "Any Network", systemImage: "network", tint: .orange)
            }

            switch profile.trustRequirement {
            case .strictAppleARD:
                RemoteBadge(text: "Apple ARD", systemImage: "lock.shield.fill", tint: .blue)
            case .allowLegacyVNC:
                RemoteBadge(text: "Legacy VNC", systemImage: "exclamationmark.shield", tint: .orange)
            case .allowUnauthenticated:
                RemoteBadge(text: "Unauthenticated", systemImage: "shield.slash", tint: .red)
            }
        }
    }
}

struct RemoteBadge: View {
    let text: String
    let systemImage: String
    let tint: Color

    var body: some View {
        Label(text, systemImage: systemImage)
            .labelStyle(.titleAndIcon)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(tint.opacity(0.12), in: Capsule())
    }
}

/// Live probe details: RFB banner, offered security types, Apple ARD status, latency.
struct RemoteProbeResultView: View {
    let result: RFBProbeResult

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Label {
                Text("\(result.protocolBanner) · \(result.latencyMilliseconds) ms")
            } icon: {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            }
            Text("Offered: \(RemoteSecurityTypeName.list(result.offeredSecurityTypes))")
                .foregroundStyle(.secondary)
            Label(
                result.supportsAppleARD ? "Apple ARD (Type 30) available" : "Apple ARD not offered",
                systemImage: result.supportsAppleARD ? "lock.shield.fill" : "exclamationmark.shield.fill"
            )
            .foregroundStyle(result.supportsAppleARD ? Color.green : Color.orange)
            if result.allowsUnauthenticated {
                Label("Server accepts unauthenticated sessions", systemImage: "shield.slash")
                    .foregroundStyle(.red)
            }
        }
        .font(.caption)
    }
}

enum RemoteSecurityTypeName {
    static func name(_ type: UInt8) -> String {
        switch type {
        case RFBSecurityType.none.rawValue: return "None (1)"
        case RFBSecurityType.vncAuthentication.rawValue: return "VNC (2)"
        case RFBSecurityType.appleDH.rawValue: return "Apple ARD (30)"
        default: return "Type \(type)"
        }
    }

    static func list(_ types: [UInt8]) -> String {
        types.isEmpty ? "none" : types.map(name).joined(separator: ", ")
    }
}

import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import SwiftUI

struct MenuBarPopoverView: View {
    @ObservedObject var model: KCSecretMacAppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerBar

            if let banner = model.statusBanner {
                Text(banner)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
            }

            if !model.pendingApprovals.isEmpty {
                approvalSection
            }

            Divider()

            if !model.isUnlocked {
                lockedStateView
            } else {
                vaultQuickList
            }

            Spacer(minLength: 0)
            footerBar
        }
        .padding(14)
        .onAppear { model.refresh() }
    }

    private var headerBar: some View {
        HStack {
            Image(systemName: model.isUnlocked ? "lock.open.fill" : "lock.fill")
                .foregroundStyle(model.isUnlocked ? .green : .orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("kc-secret")
                    .font(.headline)
                Text(model.swiftailSnapshot.state == .running ? "Swiftail: \(model.swiftailSnapshot.fqdn ?? "connected")" : "Swiftail: \(model.swiftailSnapshot.state.rawValue)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if model.isUnlocked {
                Button("Lock") { model.lock() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            } else {
                Button("Unlock") { model.unlock() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
            }
        }
    }

    private var approvalSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Pending Agent Approvals (\(model.pendingApprovals.count))", systemImage: "hand.raised.fill")
                .font(.subheadline.bold())
                .foregroundStyle(.orange)

            ForEach(model.pendingApprovals) { item in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(item.request.keys.joined(separator: ", "))
                            .font(.system(.callout, design: .monospaced).bold())
                        Spacer()
                        if let action = item.request.action, !action.isEmpty {
                            Text(action)
                                .font(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.blue.opacity(0.15), in: Capsule())
                        }
                    }
                    if let domain = item.request.domain, !domain.isEmpty {
                        Label("Domain: \(domain)", systemImage: "lock.shield")
                            .font(.caption.weight(.medium))
                    }
                    if let reason = item.request.reason, !reason.isEmpty {
                        Text("Reason: \(reason)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let caller = item.request.callerProcess {
                        Text("Caller: \(caller)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let cmd = item.request.commandSummary {
                        Text("Command: \(cmd)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    if let cwd = item.request.workingDirectory {
                        Text("Directory: \(cwd)")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    HStack(spacing: 6) {
                        Button("Touch ID로 승인") {
                            model.resolveApproval(item, action: .approveOnce)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)

                        if item.request.requiredAuthLevel == .standard {
                            Button("5분간 허용") {
                                model.resolveApproval(item, action: .approveWithSessionCache)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        Button("거절", role: .destructive) {
                            model.resolveApproval(item, action: .deny)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
            }
        }
    }

    private var lockedStateView: some View {
        VStack(spacing: 10) {
            Spacer()
            Image(systemName: "touchid")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text("Vault Locked")
                .font(.headline)
            Text("Unlock with Touch ID, Apple Watch, or your macOS system password.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("Unlock Vault") { model.unlock() }
                .buttonStyle(.borderedProminent)
            Spacer()
        }
        .frame(maxWidth: .infinity)
    }

    private var vaultQuickList: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("Search secrets, env keys, or tags...", text: $model.searchText)
                .textFieldStyle(.roundedBorder)

            if model.filteredRecords.isEmpty {
                Text("No matching secrets.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(model.filteredRecords, id: \.id) { record in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(record.title)
                                        .font(.callout.weight(.medium))
                                    Text("\(record.maskedPreview) · \(record.policy.effectiveAuthLevel.rawValue)")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button {
                                    model.copySecretWithAutoClear(record)
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                                .buttonStyle(.borderless)
                                .help("Copy (auto-clears in 30s)")
                            }
                            .padding(8)
                            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }
            }
        }
    }

    private var footerBar: some View {
        HStack {
            Button("Open Vault & Settings") {
                openWindow(id: "vault-window")
                NSApp.activate(ignoringOtherApps: true)
            }
            .buttonStyle(.link)
            Spacer()
            Button("Quit") {
                model.ipcServer.stop()
                model.swiftailProvider.stop()
                NSApp.terminate(nil)
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
        }
        .font(.caption)
    }
}

import AppKit
import KcSecretAppCore
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import SwiftUI

struct MenuBarPopoverView: View {
    @ObservedObject var model: KCSecretMacAppModel
    @Environment(\.openWindow) private var openWindow

    private var vault: VaultSession { model.core.vault }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerBar

            if let banner = model.statusBanner {
                MacStatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
            }

            if model.pendingApprovalCount > 0 {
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
        .onAppear {
            model.refresh()
            if model.cloudKitSyncEnabled {
                model.refreshRemoteRelayRequests(silent: true)
            }
        }
    }

    private var remoteStatusText: String {
        let status = model.cloudKitStatus
        if status.autoSyncEnabled {
            return "\(status.autoSyncText) · \(status.deviceText) · \(status.lastSuccessText)"
        }
        switch model.swiftailSnapshot.state {
        case .running: return "자동 동기화 꺼짐 · 원격 연결 켜짐 (Swiftail)"
        case .starting: return "자동 동기화 꺼짐 · 원격 연결 시작 중..."
        case .needsLogin, .needsMachineAuth: return "자동 동기화 꺼짐 · 원격 연결 인증 필요"
        case .stopped: return "자동 동기화 꺼짐"
        case .failed: return "자동 동기화 꺼짐 · 원격 연결 오류"
        }
    }

    private var headerBar: some View {
        HStack(spacing: 10) {
            if let icon = KCSecretMacBrandIcon.nsImage {
                Image(nsImage: icon)
                    .resizable()
                    .frame(width: 30, height: 30)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            } else {
                Image(systemName: model.isUnlocked ? "lock.open.fill" : "lock.fill")
                    .foregroundStyle(model.isUnlocked ? .green : .orange)
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text("kc-secret")
                        .font(.headline)
                    Label(
                        model.isUnlocked ? "잠금 해제됨" : "잠김",
                        systemImage: model.isUnlocked ? "lock.open.fill" : "lock.fill"
                    )
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(model.isUnlocked ? .green : .orange)
                }
                Text(remoteStatusText)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer()

            if model.isUnlocked {
                Button("잠금") { model.lock() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            } else if canUnlockRemotely {
                HStack(spacing: 6) {
                    Button("Mac 해제") { model.unlock() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(model.isUnlocking)
                        .help("Touch ID · Apple Watch · Mac 암호로 이 Mac에서 직접 해제")
                    remoteUnlockButton(title: "iPhone Face ID")
                }
            } else {
                Button("잠금 해제") { model.unlock() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(model.isUnlocking)
            }
        }
    }

    private var canUnlockRemotely: Bool {
        model.cloudKitSyncEnabled && !model.pairedDevices.isEmpty
    }

    @ViewBuilder
    private func remoteUnlockButton(title: String) -> some View {
        if model.isWaitingForRemoteUnlock {
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Button("취소") { model.cancelRemoteUnlock() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
        } else {
            Button(title) { model.unlockWithRemoteIOS() }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(model.isUnlocking)
        }
    }

    private var approvalSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("대기 중인 승인 요청 (\(model.pendingApprovalCount))", systemImage: "hand.raised.fill")
                .font(.subheadline.bold())
                .foregroundStyle(.orange)

            ScrollView {
                VStack(spacing: 8) {
                    ForEach(model.pendingApprovals) { item in
                        MacApprovalCardView(item: item, model: model)
                    }
                    ForEach(model.core.inbox.items) { item in
                        RemoteApprovalCardView(item: item, model: model)
                    }
                }
            }
            .frame(maxHeight: 280)
        }
    }

    private var lockedStateView: some View {
        VStack(spacing: 10) {
            Spacer()
            Image(systemName: canUnlockRemotely ? "faceid" : "touchid")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text("보관함이 잠겨 있습니다")
                .font(.headline)
            Text(
                canUnlockRemotely
                    ? "Mac 암호 입력 없이 iPhone Face ID만으로 바로 잠금을 해제할 수 있습니다."
                    : "Touch ID, Apple Watch 또는 Mac 암호로 잠금을 해제하세요."
            )
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if canUnlockRemotely {
                if model.isWaitingForRemoteUnlock {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("iPhone Face ID 응답 대기 중…")
                        Button("취소") { model.cancelRemoteUnlock() }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                } else {
                    Button {
                        model.unlockWithRemoteIOS()
                    } label: {
                        Label("iPhone Face ID로 잠금 해제", systemImage: "faceid")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isUnlocking)
                }

                Button("Mac에서 직접 잠금 해제") { model.unlock() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isUnlocking)
            } else {
                Button("보관함 잠금 해제") { model.unlock() }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isUnlocking)
            }
            Spacer()
        }
        .frame(maxWidth: .infinity)
    }

    @ViewBuilder
    private var vaultQuickList: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("이름, 도메인, 키 또는 태그 검색...", text: Bindable(vault).query.text)
                .textFieldStyle(.roundedBorder)

            switch vault.loadState {
            case .failed(let message):
                loadFailedView(message)
            case .idle:
                ProgressView("보관함을 여는 중…")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 16)
            case .loaded:
                loadedList
            }
        }
    }

    private func loadFailedView(_ message: String) -> some View {
        VStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 24))
                .foregroundStyle(.orange)
            Text("보관함을 읽지 못했습니다")
                .font(.subheadline.weight(.semibold))
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .lineLimit(3)
            Button("다시 시도") { vault.reload() }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 16)
    }

    @ViewBuilder
    private var loadedList: some View {
        if vault.records.isEmpty {
            VStack(spacing: 10) {
                Spacer(minLength: 16)
                Image(systemName: "key.horizontal")
                    .font(.system(size: 28))
                    .foregroundStyle(.secondary)
                Text("저장된 시크릿이 없습니다")
                    .font(.subheadline.weight(.semibold))
                Text("자주 쓰는 API 키나 웹사이트 로그인을 보관함에 추가해 보세요.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button {
                    openNewItemComposer()
                } label: {
                    Label("시크릿 추가하기", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                Spacer(minLength: 16)
            }
            .frame(maxWidth: .infinity)
        } else if vault.visibleRecords.isEmpty {
            VStack(spacing: 8) {
                Text("검색 결과가 없습니다.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("검색 초기화") {
                    model.searchText = ""
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 16)
        } else {
            ScrollView {
                LazyVStack(spacing: 6) {
                    ForEach(vault.visibleRecords, id: \.id) { record in
                        quickRow(record)
                    }
                }
            }
        }
    }

    private func quickRow(_ record: SecretRecordMetadata) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(record.title)
                    .font(.callout.weight(.medium))
                HStack(spacing: 4) {
                    Text(record.maskedPreview)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    if let domain = record.domain, !domain.isEmpty {
                        Text("· \(domain)")
                            .font(.caption2)
                            .foregroundStyle(Color.accentColor)
                    }
                }
            }
            Spacer()
            Button {
                model.copySecret(record)
            } label: {
                Image(systemName: model.recentlyCopiedRecordID == record.id ? "checkmark" : "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .help("복사 (30초 후 자동 삭제)")
            .accessibilityLabel("\(record.title) 값 복사")
        }
        .padding(8)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    private var footerBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Button {
                    model.requestProxyAuthFromOtherDevice(reason: "")
                } label: {
                    Label("다른 기기에 대리인증", systemImage: "person.2.badge.key.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.pairedDevices.isEmpty || model.isRequestingProxyAuth || !model.cloudKitSyncEnabled)

                if model.isRequestingProxyAuth {
                    ProgressView("응답 대기 중")
                        .controlSize(.small)
                    Button("취소") {
                        model.cancelProxyAuthRequest()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else if let status = model.proxyAuthStatusText, status != model.statusBanner?.text {
                    Text(status)
                        .foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 8) {
                Button {
                    openNewItemComposer()
                } label: {
                    Label("새 항목", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .help(model.isUnlocked ? "새 보안 항목 추가" : "잠금을 해제하면 새 항목 작성 화면이 열립니다")

                Button("Mac KCSecret 열기") {
                    openWindowTab(0)
                    model.presentPendingApprovalPanelIfNeeded()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    openWindowTab(2)
                } label: {
                    Label("기기 설정", systemImage: "iphone.and.arrow.forward")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()

                Button("종료") {
                    model.prepareForQuit()
                    NSApp.terminate(nil)
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
            }
        }
        .font(.caption)
    }

    /// Records the intent; `VaultWorkspaceTab` opens the composer once it is mounted and unlocked.
    private func openNewItemComposer() {
        model.pendingOpenNewComposer = true
        openWindowTab(0)
    }

    private func openWindowTab(_ tab: Int) {
        model.selectedWindowTab = tab
        openWindow(id: "vault-window")
        NSApp.activate(ignoringOtherApps: true)
    }
}

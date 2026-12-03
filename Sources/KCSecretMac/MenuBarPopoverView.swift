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
                MacStatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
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

    private var remoteStatusText: String {
        if model.settings.cloudKitSyncEnabled && !model.pairedDevices.isEmpty {
            let names = model.pairedDevices.map(\.deviceName).joined(separator: " · ")
            return "\(names) 연결됨 (CloudKit)"
        }
        switch model.swiftailSnapshot.state {
        case .running:
            return "원격 연결 켜짐 (Swiftail)"
        case .starting:
            return "원격 연결 시작 중..."
        case .needsLogin, .needsMachineAuth:
            return "원격 연결 인증 필요"
        case .stopped:
            return "CloudKit 동기화 대기 중"
        case .failed:
            return "원격 연결 오류"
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
            }

            Spacer()

            if model.isUnlocked {
                Button("잠금") { model.lock() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            } else if !model.pairedDevices.isEmpty {
                HStack(spacing: 6) {
                    Button("Mac 해제") { model.unlock() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help("Touch ID · Apple Watch · Mac 암호로 이 Mac에서 직접 해제")
                    Button(model.isWaitingForRemoteUnlock ? "iPhone 대기 중…" : "iPhone Face ID") {
                        model.unlockWithRemoteIOS()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(model.isWaitingForRemoteUnlock)
                }
            } else {
                Button("잠금 해제") { model.unlock() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
            }
        }
    }

    private var approvalSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("대기 중인 승인 요청 (\(model.pendingApprovals.count))", systemImage: "hand.raised.fill")
                .font(.subheadline.bold())
                .foregroundStyle(.orange)

            ForEach(model.pendingApprovals) { item in
                MacApprovalCardView(item: item, model: model)
            }
        }
    }

    private var lockedStateView: some View {
        VStack(spacing: 10) {
            Spacer()
            Image(systemName: !model.pairedDevices.isEmpty ? "faceid" : "touchid")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text("보관함이 잠겨 있습니다")
                .font(.headline)
            Text(
                !model.pairedDevices.isEmpty
                    ? "Mac 암호 입력 없이 iPhone Face ID만으로 바로 잠금을 해제할 수 있습니다."
                    : "Touch ID, Apple Watch 또는 Mac 암호로 잠금을 해제하세요."
            )
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if !model.pairedDevices.isEmpty {
                Button {
                    model.unlockWithRemoteIOS()
                } label: {
                    Label(
                        model.isWaitingForRemoteUnlock ? "iPhone Face ID 응답 대기 중…" : "iPhone Face ID로 잠금 해제",
                        systemImage: "faceid"
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.isWaitingForRemoteUnlock)

                Button("Mac에서 직접 잠금 해제") { model.unlock() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            } else {
                Button("보관함 잠금 해제") { model.unlock() }
                    .buttonStyle(.borderedProminent)
            }
            Spacer()
        }
        .frame(maxWidth: .infinity)
    }

    private var vaultQuickList: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("이름, 도메인, 키 또는 태그 검색...", text: $model.searchText)
                .textFieldStyle(.roundedBorder)

            if model.records.isEmpty {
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
                        openWindowTab(0)
                    } label: {
                        Label("시크릿 추가하기", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    Spacer(minLength: 16)
                }
                .frame(maxWidth: .infinity)
            } else if model.filteredRecords.isEmpty {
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
                        ForEach(model.filteredRecords, id: \.id) { record in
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
                                    model.copySecretWithAutoClear(record)
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                                .buttonStyle(.borderless)
                                .help("복사 (30초 후 자동 삭제)")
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
                    HStack(spacing: 8) {
                        Button {
                            model.openNewSecretComposerTrigger += 1
                            openWindowTab(0)
                        } label: {
                            Label("새 항목", systemImage: "plus")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)

                        Button("보관함 열기") {
                            openWindowTab(0)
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
                            model.ipcServer.stop()
                            model.swiftailProvider.stop()
                            NSApp.terminate(nil)
                        }
                        .buttonStyle(.borderless)
                        .foregroundStyle(.secondary)
                    }
                    .font(.caption)
    }

    private func openWindowTab(_ tab: Int) {
        model.selectedWindowTab = tab
        openWindow(id: "vault-window")
        NSApp.activate(ignoringOtherApps: true)
    }
}


/// Approval card shared by the menu-bar popover and the floating Mac approval panel.
struct MacApprovalCardView: View {
    let item: PendingApprovalItem
    @ObservedObject var model: KCSecretMacAppModel

    private var actionInfo: (title: String, icon: String) {
        switch item.request.action {
        case "mac_ui_app":
            return ("Mac 앱 제어 승인", "macwindow.badge.plus")
        case "agent_tool":
            return ("에이전트 도구 실행 승인", "terminal.fill")
        case let action? where !action.isEmpty:
            return (action, "hand.raised.fill")
        default:
            return ("시크릿 접근 승인", "key.fill")
        }
    }

    private var cardTitle: String {
        item.request.keys.isEmpty ? actionInfo.title : item.request.keys.joined(separator: ", ")
    }

    private var showsSessionCache: Bool {
        !item.request.keys.isEmpty && item.request.requiredAuthLevel == .standard
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                if item.request.keys.isEmpty {
                    Label(cardTitle, systemImage: actionInfo.icon)
                        .font(.callout.bold())
                } else {
                    Text(cardTitle)
                        .font(.system(.callout, design: .monospaced).bold())
                    Spacer()
                    Label(actionInfo.title, systemImage: actionInfo.icon)
                        .labelStyle(.titleAndIcon)
                        .font(.caption2.bold())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.blue.opacity(0.15), in: Capsule())
                }
            }
            if let domain = item.request.domain, !domain.isEmpty {
                Label("대상: \(domain)", systemImage: "lock.shield")
                    .font(.caption.weight(.medium))
            }
            if let reason = item.request.reason, !reason.isEmpty {
                Text("사유: \(reason)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let caller = item.request.callerProcess {
                Text("요청 앱: \(caller)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let cmd = item.request.commandSummary {
                Text("명령: \(cmd)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            if let cwd = item.request.workingDirectory {
                Text("경로: \(cwd)")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            HStack(spacing: 6) {
                Button {
                    model.resolveApproval(item, action: .approveOnce)
                } label: {
                    Label("Mac 인증으로 승인", systemImage: "touchid")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .help("Touch ID · Apple Watch · Mac 암호 (LAContext.deviceOwnerAuthentication)")

                if showsSessionCache {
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

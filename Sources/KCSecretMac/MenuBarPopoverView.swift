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
            if model.settings.cloudKitSyncEnabled {
                model.refreshRemoteRelayRequests(silent: true)
            }
        }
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
            Label("대기 중인 승인 요청 (\(model.pendingApprovalCount))", systemImage: "hand.raised.fill")
                .font(.subheadline.bold())
                .foregroundStyle(.orange)

            ScrollView {
                VStack(spacing: 8) {
                    ForEach(model.pendingApprovals) { item in
                        MacApprovalCardView(item: item, model: model)
                    }
                    ForEach(model.remoteIncomingRequests, id: \.request.id) { envelope in
                        CrossDeviceProxyApprovalCardView(envelope: envelope, model: model)
                    }
                }
            }
            .frame(maxHeight: 210)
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
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Button {
                    model.requestProxyAuthFromOtherDevice(reason: "")
                } label: {
                    Label("다른 기기에 대리인증", systemImage: "person.2.badge.key.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.pairedDevices.isEmpty || model.isRequestingProxyAuth)

                if model.isRequestingProxyAuth {
                    ProgressView("응답 대기 중")
                        .controlSize(.small)
                    Button("취소") {
                        model.cancelProxyAuthRequest()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else if let status = model.proxyAuthStatus, status != model.statusBanner?.text {
                    Text(status)
                        .foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 8) {
                Button {
                    model.openNewSecretComposerTrigger += 1
                    openWindowTab(0)
                } label: {
                    Label("새 항목", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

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
                    model.ipcServer.stop()
                    model.swiftailProvider.stop()
                    NSApp.terminate(nil)
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
            }
        }
        .font(.caption)
    }

    private func openWindowTab(_ tab: Int) {
        model.selectedWindowTab = tab
        openWindow(id: "vault-window")
        NSApp.activate(ignoringOtherApps: true)
    }
}


private extension ApprovalRequest {
    var macApprovalAction: (title: String, icon: String) {
        switch action {
        case "proxy_auth":
            return ("다른 기기 대리인증", "person.2.badge.key.fill")
        case "mac_ui_app":
            return ("Mac 앱 제어 승인", "macwindow.badge.plus")
        case "agent_tool":
            return ("에이전트 도구 실행 승인", "terminal.fill")
        case let action? where !action.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty:
            return (action, "hand.raised.fill")
        default:
            return ("시크릿 접근 승인", "key.fill")
        }
    }

    var macApprovalTitle: String {
        let names = keys.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        return names.isEmpty ? macApprovalAction.title : names.joined(separator: ", ")
    }
}

struct CrossDeviceProxyApprovalCardView: View {
    let envelope: HybridApprovalDispatchEnvelope
    @ObservedObject var model: KCSecretMacAppModel

    private var request: ApprovalRequest { envelope.request }

    private var requesterName: String {
        let pairedName = model.pairedDevices.first { $0.deviceID == request.requesterDeviceID }?.deviceName
        return pairedName ?? request.domain ?? "다른 기기"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("다른 기기 대리인증 요청", systemImage: "person.2.badge.key.fill")
                .font(.caption.bold())
                .foregroundStyle(.indigo)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(.indigo.opacity(0.12), in: Capsule())

            Text(request.macApprovalTitle)
                .font(.callout.bold())
            Label(requesterName, systemImage: "desktopcomputer.and.macbook")
                .font(.caption)
            if let domain = request.domain, !domain.isEmpty, domain != requesterName {
                Text("대상 \(domain)")
                    .font(.caption)
            }
            if let caller = request.callerProcess, !caller.isEmpty, caller != requesterName {
                Text("요청 앱 \(caller)")
                    .font(.caption)
            }
            if let reason = request.reason, !reason.isEmpty {
                Text(reason)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let summary = request.commandSummary, !summary.isEmpty, summary != request.reason {
                Text(summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 6) {
                Button {
                    model.respondToCrossMacRequest(envelope, approve: true)
                } label: {
                    Label("Mac 인증으로 대리 승인", systemImage: "touchid")
                }
                .buttonStyle(.borderedProminent)

                Button("거절", role: .destructive) {
                    model.respondToCrossMacRequest(envelope, approve: false)
                }
                .buttonStyle(.bordered)
            }
            .controlSize(.small)
            .disabled(model.remoteRespondingRequestIDs.contains(request.id))
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.indigo.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
    }
}

/// Approval card shared by the menu-bar popover and the floating Mac approval panel.
struct MacApprovalCardView: View {
    let item: PendingApprovalItem
    @ObservedObject var model: KCSecretMacAppModel

    private var actionInfo: (title: String, icon: String) { item.request.macApprovalAction }

    private var cardTitle: String {
        item.request.macApprovalTitle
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

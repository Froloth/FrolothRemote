import KcSecretDesign
import KcSecretDomain
import KcSecretProtocol
import RFBKit
import SwiftUI

/// Fullscreen remote Mac session view hosting the Metal viewport, status HUD, error/reconnect
/// overlays, and the compact on-screen modifier bar. HUD chrome is the only place that uses materials.
struct VNCSessionView: View {
    @State private var session: VNCSessionController
    @State private var username: String
    @State private var password = ""
    @State private var isToolbarHidden = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showingResolution = false
    @State private var showsStatistics = false
    @AppStorage("remotesudo.vnc.autoRestoreResolution") private var autoRestoreResolution = true
    @State private var originalDisplayModeID: Int32?
    @State private var pendingPreview: (token: UUID, label: String)?
    @State private var resolutionNotice: String?
    @State private var resolutionTask: Task<Void, Never>?
    let displayRequest: @MainActor (DisplayControl.Action) async throws -> DisplayControl.Result
    let onClose: () -> Void

    init(
        profile: RemoteHostProfile,
        displayRequest: @escaping @MainActor (DisplayControl.Action) async throws -> DisplayControl.Result,
        passwordProvider: @escaping @MainActor (RemoteHostProfile) async throws -> String,
        onConnected: @escaping @MainActor (UUID) -> Void,
        transportFactory: @escaping @Sendable (String, UInt16, TimeInterval) -> any RFBTransport = { host, port, timeout in
            NWConnectionTransport(host: host, port: port, connectTimeoutSeconds: timeout)
        },
        onClose: @escaping () -> Void
    ) {
        _username = State(initialValue: profile.username)
        self._session = State(
            initialValue: VNCSessionController(
                profile: profile,
                passwordProvider: passwordProvider,
                onConnected: onConnected,
                transportFactory: transportFactory
            )
        )
        self.displayRequest = displayRequest
        self.onClose = onClose
    }

    var body: some View {
        ZStack {
            DesignTokens.Colors.canvas
                .ignoresSafeArea()

            if session.needsLogin {
                loginForm
            } else if session.isConnected {
                VNCViewportView(session: session)
                    .ignoresSafeArea()
                controls
                if session.showDisplayHelp {
                    overlayPanel {
                        Text(session.framesReceived == 0 ? "Mac 화면을 기다리고 있습니다" : "Mac 화면이 계속 검게 보이나요?")
                            .font(DesignTokens.Typography.headline)
                        Text("Mac을 깨운 뒤 새로고침하세요. 계속 검으면 Mac의 화면 공유 또는 원격 관리를 다시 켠 뒤 재연결하세요.")
                            .font(DesignTokens.Typography.subheadline)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: IOSLayout.popoverWidth)
                        HStack(spacing: DesignTokens.Spacing.md) {
                            Button("닫기") { session.showDisplayHelp = false }
                            Button("새로고침") { session.requestFullRefresh() }
                            Button("재연결") { session.connect() }
                        }
                        .buttonStyle(.bordered)
                    }
                }
            } else {
                statusOverlay
            }
        }
        .environment(\.colorScheme, .dark)
        .statusBarHidden(true)
        .persistentSystemOverlays(.hidden)
        .designMotion(trigger: session.lastClipboardNotice)
        .sheet(isPresented: $showingResolution) {
            MacResolutionSheet(request: displayRequest)
                .presentationDetents([.medium, .large])
        }
        .onChange(of: session.isConnected) { _, connected in
            if !connected { showingResolution = false }
        }
        .onAppear { session.connect() }
        .onDisappear {
            password = ""
            resolutionTask?.cancel()
            restoreResolutionOnExitIfNeeded()
            session.disconnect()
        }
    }

    private var loginForm: some View {
        NavigationStack {
            Form {
                Section("접속할 Mac") {
                    Text(session.profile.displayTitle)
                    Text(session.profile.endpointSummary)
                        .font(DesignTokens.Typography.caption2Mono)
                }
                Section {
                    if let notice = session.loginNotice {
                        Text(notice).foregroundStyle(DesignTokens.Colors.warning)
                    }
                    if session.profile.authKind.requiresUsername {
                        TextField("Mac 계정 이름", text: $username)
                            .textContentType(.username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    SecureField(session.profile.authKind.requiresUsername ? "Mac 로그인 암호" : "VNC 암호", text: $password)
                        .textContentType(.password)
                        .submitLabel(.go)
                        .onSubmit { login() }
                } footer: {
                    Text("입력한 정보는 이번 연결에만 사용합니다. 저장하려면 Mac 카드에서 연결을 편집하세요.")
                }
                Button("로그인", action: login)
                    .disabled(!canLogin)
            }
            .navigationTitle("화면 제어")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("취소", action: onClose)
                }
            }
        }
    }

    private var canLogin: Bool {
        !password.isEmpty && (!session.profile.authKind.requiresUsername ||
            !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
    }

    private func login() {
        guard canLogin else { return }
        session.connect(username: username, password: password)
        password = ""
    }

    private var controls: some View {
        VStack(spacing: DesignTokens.Spacing.sm) {
            topStatusBar
            if let preview = pendingPreview {
                HStack(spacing: DesignTokens.Spacing.sm) {
                    Image(systemName: "display")
                        .foregroundStyle(DesignTokens.Colors.accent)
                        .accessibilityHidden(true)
                    Text("\(preview.label) 적용됨 (30초 내 유지하지 않으면 자동 복원)")
                        .font(DesignTokens.Typography.caption)
                        .foregroundStyle(DesignTokens.Colors.textPrimary)
                    Spacer(minLength: DesignTokens.Spacing.xs)
                    Button("유지") { confirmPreview(keep: true) }
                        .font(DesignTokens.Typography.caption.weight(.semibold))
                        .buttonStyle(.borderedProminent)
                        .tint(DesignTokens.Colors.accent)
                    Button("되돌리기") { confirmPreview(keep: false) }
                        .font(DesignTokens.Typography.caption)
                        .buttonStyle(.bordered)
                }
                .padding(.horizontal, DesignTokens.Spacing.md)
                .padding(.vertical, DesignTokens.Spacing.xs)
                .background(.ultraThinMaterial)
                .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.md, style: .continuous))
                .padding(.horizontal, DesignTokens.Spacing.lg)
            } else if let resolutionNotice {
                HStack(spacing: DesignTokens.Spacing.sm) {
                    Text(resolutionNotice)
                        .font(DesignTokens.Typography.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                    Spacer(minLength: DesignTokens.Spacing.xs)
                    Button("닫기") { self.resolutionNotice = nil }
                        .font(DesignTokens.Typography.caption)
                        .buttonStyle(.bordered)
                }
                .padding(.horizontal, DesignTokens.Spacing.md)
                .padding(.vertical, DesignTokens.Spacing.xs)
                .background(.ultraThinMaterial)
                .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.md, style: .continuous))
                .padding(.horizontal, DesignTokens.Spacing.lg)
            }
            if showsStatistics, let debugLine = session.debugTelemetrySummary {
                HStack(spacing: DesignTokens.Spacing.sm) {
                    Text(debugLine)
                        .font(DesignTokens.Typography.caption2Mono)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .multilineTextAlignment(.leading)
                    Spacer(minLength: DesignTokens.Spacing.xs)
                    Button("Zlib") {
                        session.switchEncodingsAndRefresh([.zlib, .copyRect, .raw, .desktopSize])
                    }
                    .font(DesignTokens.Typography.caption2Mono)
                    .buttonStyle(.bordered)
                    Button("Raw") {
                        session.switchEncodingsAndRefresh([.raw, .copyRect, .desktopSize])
                    }
                    .font(DesignTokens.Typography.caption2Mono)
                    .buttonStyle(.bordered)
                    Button("ZRLE") {
                        session.switchEncodingsAndRefresh([.zrle, .copyRect, .raw, .desktopSize])
                    }
                    .font(DesignTokens.Typography.caption2Mono)
                    .buttonStyle(.bordered)
                }
                .padding(.horizontal, DesignTokens.Spacing.md)
                .padding(.vertical, DesignTokens.Spacing.xs)
                .background(.ultraThinMaterial)
                .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.md, style: .continuous))
                .padding(.horizontal, DesignTokens.Spacing.lg)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Spacer()
            if !isToolbarHidden {
                VNCModifierBar(session: session) {
                    session.disconnect()
                    onClose()
                }
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
    }

    private var stateTone: RemoteSudoStatusTone {
        switch session.connectionState {
        case .connected: return .success
        case .connecting, .authenticating: return .neutral
        case .failed: return .danger
        case .disconnected: return .warning
        }
    }

    private var stateSymbol: String {
        switch session.connectionState {
        case .connected: return "checkmark.circle.fill"
        case .connecting, .authenticating: return "arrow.triangle.2.circlepath"
        case .failed: return "exclamationmark.triangle.fill"
        case .disconnected: return "bolt.slash.fill"
        }
    }

    private var topStatusBar: some View {
        HStack(spacing: DesignTokens.Spacing.rowGap) {
            HStack(spacing: DesignTokens.Spacing.sm) {
                Image(systemName: stateSymbol)
                    .foregroundStyle(stateTone.foregroundColor)
                    .accessibilityHidden(true)
                Text(session.profile.displayTitle)
                    .font(DesignTokens.Typography.subheadline.weight(.semibold))
                    .lineLimit(1)
                Text("·")
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                Text(session.statusLabel)
                    .font(DesignTokens.Typography.caption)
                    .monospacedDigit()
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, DesignTokens.Spacing.md)
            .padding(.vertical, DesignTokens.Spacing.sm)
            .background(.ultraThinMaterial)
            .clipShape(Capsule())
            .accessibilityElement(children: .combine)

            if let notice = session.lastClipboardNotice {
                Label(notice, systemImage: "doc.on.clipboard.fill")
                    .font(DesignTokens.Typography.caption.weight(.medium))
                    .padding(.horizontal, DesignTokens.Spacing.md)
                    .padding(.vertical, DesignTokens.Spacing.sm)
                    .background(.ultraThinMaterial)
                    .clipShape(Capsule())
                    .transition(.opacity)
            }

            Spacer()

            if session.isConnected {
                Menu {
                    Button("전체 보기", systemImage: "arrow.down.right.and.arrow.up.left") {
                        session.resetZoom()
                    }
                    Button("화면 채우기", systemImage: "arrow.up.left.and.arrow.down.right") {
                        session.renderer.transform.fill()
                    }
                    Toggle("전송 통계", isOn: $showsStatistics)
                    Divider()
                    Picker(
                        "화질",
                        selection: Binding(
                            get: { session.colorQuality },
                            set: { session.setColorQuality($0) }
                        )
                    ) {
                        ForEach(VNCColorQuality.allCases) { quality in
                            Text(quality.label).tag(quality)
                        }
                    }
                    Divider()
                    Menu("원격 해상도", systemImage: "display") {
                        Button("고속 (1280×720 · 전송량↓)") {
                            applyResolutionPreset(targetWidth: 1280)
                        }
                        Button("표준 (1920×1080)") {
                            applyResolutionPreset(targetWidth: 1920)
                        }
                        if originalDisplayModeID != nil {
                            Button("원래 해상도로 복원", systemImage: "arrow.uturn.backward") {
                                restoreOriginalResolution()
                            }
                        }
                        Divider()
                        Toggle("연결 종료 시 원래 해상도 복원", isOn: $autoRestoreResolution)
                        Button("세부 해상도 목록…", systemImage: "list.bullet") {
                            showingResolution = true
                        }
                    }
                } label: {
                    Label("화면 크기", systemImage: "arrow.up.left.and.arrow.down.right.circle.fill")
                        .labelStyle(.iconOnly)
                        .font(DesignTokens.Typography.title)
                        .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
                        .background(.ultraThinMaterial)
                        .clipShape(Circle())
                }
                Button {
                    session.requestFullRefresh()
                } label: {
                    Label("화면 새로고침", systemImage: "arrow.clockwise.circle.fill")
                        .labelStyle(.iconOnly)
                        .font(DesignTokens.Typography.title)
                        .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
                        .background(.ultraThinMaterial)
                        .clipShape(Circle())
                }
            }

            Button {
                withAnimation(DesignTokens.Motion.standard(reduceMotion: reduceMotion)) {
                    isToolbarHidden.toggle()
                }
            } label: {
                Label(
                    isToolbarHidden ? "HUD 보기" : "HUD 숨기기",
                    systemImage: isToolbarHidden ? "chevron.up.circle.fill" : "chevron.down.circle.fill"
                )
                .labelStyle(.iconOnly)
                .font(DesignTokens.Typography.title)
                .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
                .background(.ultraThinMaterial)
                .clipShape(Circle())
            }
            // No Esc shortcut here: hardware Esc must reach the remote Mac.
        }
        .padding(.horizontal, DesignTokens.Spacing.lg)
        .padding(.top, DesignTokens.Spacing.md)
    }

    @ViewBuilder
    private var statusOverlay: some View {
        switch session.connectionState {
        case .connecting, .authenticating:
            overlayPanel {
                ProgressView()
                    .controlSize(.large)
                Text(session.statusLabel)
                    .font(DesignTokens.Typography.headline)
                    .multilineTextAlignment(.center)
                Button("취소") {
                    session.disconnect()
                    onClose()
                }
                .buttonStyle(.bordered)
            }

        case .failed(let message):
            overlayPanel {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(DesignTokens.Typography.display)
                    .foregroundStyle(DesignTokens.Colors.warning)
                Text("연결하지 못했습니다")
                    .font(DesignTokens.Typography.headline)
                Text(message)
                    .font(DesignTokens.Typography.subheadline)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: IOSLayout.popoverWidth)
                Text(session.profile.endpointSummary)
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: IOSLayout.popoverWidth)
                recoveryButtons
            }

        case .disconnected:
            overlayPanel {
                Image(systemName: "bolt.slash.fill")
                    .font(DesignTokens.Typography.display)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                Text("연결이 끊겼습니다")
                    .font(DesignTokens.Typography.headline)
                recoveryButtons
            }

        case .connected:
            EmptyView()
        }
    }

    private var recoveryButtons: some View {
        HStack(spacing: DesignTokens.Spacing.md) {
            Button("호스트 목록") {
                session.disconnect()
                onClose()
            }
            .buttonStyle(.bordered)
            Button("재연결") {
                session.connect()
            }
            .buttonStyle(.borderedProminent)
            .tint(DesignTokens.Colors.accent)
        }
    }

    private func overlayPanel<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(spacing: DesignTokens.Spacing.md, content: content)
            .padding(DesignTokens.Spacing.xl)
            .background(.regularMaterial)
            .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.sheet, style: .continuous))
    }

    private func applyResolutionPreset(targetWidth: Int) {
        resolutionTask?.cancel()
        resolutionNotice = "Mac 해상도를 변경하는 중…"
        resolutionTask = Task {
            do {
                let listReply = try await displayRequest(.list)
                guard !Task.isCancelled else { return }
                guard case let .modes(token, current, options) = listReply else {
                    if case let .failed(message) = listReply {
                        resolutionNotice = message
                    } else {
                        resolutionNotice = "Mac 해상도 목록을 가져오지 못했습니다."
                    }
                    return
                }
                guard let target = DisplayControl.Mode.recommendedRemoteMode(in: options, targetWidth: targetWidth) else {
                    resolutionNotice = "적용할 수 있는 해상도를 찾지 못했습니다."
                    return
                }
                if target.id == current {
                    resolutionNotice = "이미 \(target.pixelWidth)×\(target.pixelHeight) 해상도입니다."
                    return
                }
                if originalDisplayModeID == nil {
                    originalDisplayModeID = current
                }
                let previewReply = try await displayRequest(.preview(token: token, mode: target.id))
                guard !Task.isCancelled else { return }
                switch previewReply {
                case let .previewing(previewToken):
                    resolutionNotice = nil
                    pendingPreview = (token: previewToken, label: "\(target.pixelWidth)×\(target.pixelHeight)")
                case let .failed(message):
                    resolutionNotice = message
                default:
                    resolutionNotice = nil
                }
            } catch DisplayControl.Failure.untrusted {
                resolutionNotice = "Mac과 이 기기의 페어링을 확인하세요."
            } catch {
                guard !Task.isCancelled else { return }
                resolutionNotice = "Mac의 ‘기기 및 원격 제어’에서 해상도 변경 허용을 켜세요."
            }
        }
    }

    private func confirmPreview(keep: Bool) {
        guard let preview = pendingPreview else { return }
        pendingPreview = nil
        resolutionTask?.cancel()
        resolutionTask = Task {
            do {
                let reply = try await displayRequest(keep ? .keep(token: preview.token) : .restore(token: preview.token))
                guard !Task.isCancelled else { return }
                if case let .failed(message) = reply {
                    resolutionNotice = message
                } else if !keep {
                    originalDisplayModeID = nil
                    resolutionNotice = "이전 해상도로 복원했습니다."
                } else {
                    resolutionNotice = nil
                }
            } catch {
                guard !Task.isCancelled else { return }
                resolutionNotice = "해상도 확정 요청을 보내지 못했습니다."
            }
        }
    }

    private func restoreOriginalResolution() {
        guard let originalID = originalDisplayModeID else { return }
        if let preview = pendingPreview {
            confirmPreview(keep: false)
            return
        }
        resolutionTask?.cancel()
        resolutionNotice = "원래 해상도로 복원하는 중…"
        resolutionTask = Task {
            do {
                let listReply = try await displayRequest(.list)
                guard !Task.isCancelled else { return }
                guard case let .modes(token, current, _) = listReply else {
                    resolutionNotice = "원래 해상도를 복원하지 못했습니다."
                    return
                }
                if current == originalID {
                    originalDisplayModeID = nil
                    resolutionNotice = "이미 원래 해상도입니다."
                    return
                }
                if case let .previewing(previewToken) = try await displayRequest(.preview(token: token, mode: originalID)) {
                    _ = try await displayRequest(.keep(token: previewToken))
                    originalDisplayModeID = nil
                    resolutionNotice = "원래 해상도로 복원했습니다."
                }
            } catch {
                guard !Task.isCancelled else { return }
                resolutionNotice = "원래 해상도를 복원하지 못했습니다."
            }
        }
    }

    private func restoreResolutionOnExitIfNeeded() {
        let previewToken = pendingPreview?.token
        let originalID = autoRestoreResolution ? originalDisplayModeID : nil
        pendingPreview = nil
        originalDisplayModeID = nil
        guard previewToken != nil || originalID != nil else { return }
        let request = displayRequest
        Task { @MainActor in
            if let previewToken {
                _ = try? await request(.restore(token: previewToken))
                return
            }
            guard let originalID else { return }
            guard case let .modes(token, current, _) = try? await request(.list),
                  current != originalID,
                  case let .previewing(nextToken) = try? await request(.preview(token: token, mode: originalID))
            else { return }
            _ = try? await request(.keep(token: nextToken))
        }
    }
}

private struct MacResolutionSheet: View {
    let request: @MainActor (DisplayControl.Action) async throws -> DisplayControl.Result
    @Environment(\.dismiss) private var dismiss
    @State private var result: DisplayControl.Result?
    @State private var operation: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            List {
                switch result {
                case let .modes(token, current, options):
                    Section {
                        ForEach(options) { mode in
                            Button {
                                run(.preview(token: token, mode: mode.id))
                            } label: {
                                HStack {
                                    Text("\(mode.width.description) × \(mode.height.description)")
                                        .monospacedDigit()
                                    if mode.pixelWidth > mode.width { Text("HiDPI") }
                                    if mode.hz > 0 { Text("\(mode.hz) Hz") }
                                    Spacer()
                                    if current == mode.id { Image(systemName: "checkmark") }
                                }
                            }
                            .disabled(current == mode.id)
                        }
                    } header: {
                        Text("Mac 주 모니터")
                    } footer: {
                        Text("Mac의 실제 화면도 바뀝니다. 전송량을 줄이려면 HiDPI 표시가 없는 낮은 해상도를 선택하세요.")
                    }
                case .previewing(let token):
                    Text("화면이 잘 보이나요? 변경한 뒤 30초 안에 유지하지 않으면 이전 해상도로 돌아갑니다.")
                    Button("이 해상도 유지") { run(.keep(token: token)) }
                    Button("이전 해상도로 복원") { run(.restore(token: token)) }
                case .failed(let message):
                    Text(message)
                    Button("다시 확인") { run(.list) }
                case .done:
                    Text("해상도 설정을 완료했습니다.")
                case nil:
                    ProgressView("Mac에 요청 중…")
                }
            }
            .navigationTitle("Mac 해상도")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("닫기") { dismiss() }
                }
            }
        }
        .onAppear { run(.list) }
        .onDisappear { operation?.cancel() }
    }

    private func run(_ action: DisplayControl.Action) {
        operation?.cancel()
        result = nil
        operation = Task {
            do {
                let reply = try await request(action)
                guard !Task.isCancelled else { return }
                result = reply
                if case .done = reply { dismiss() }
            } catch DisplayControl.Failure.untrusted {
                result = .failed("Mac과 이 기기의 페어링을 확인하고 기기 목록을 동기화하세요.")
            } catch {
                guard !Task.isCancelled else { return }
                result = .failed("Mac의 기기 및 원격 제어에서 해상도 변경을 허용한 뒤 다시 확인하세요.")
            }
        }
    }
}

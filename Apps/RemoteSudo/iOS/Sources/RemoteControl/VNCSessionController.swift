import CoreGraphics
import Foundation
import KcSecretDomain
import OSLog
import Observation
import RFBKit
import UIKit

/// Touch interaction mode for the remote desktop viewport.
enum VNCInputMode: String, CaseIterable, Identifiable, Sendable {
    case trackpad
    case directTouch

    var id: String { rawValue }

    var label: String {
        switch self {
        case .trackpad: return "트랙패드"
        case .directTouch: return "직접 터치"
        }
    }

    var systemImage: String {
        switch self {
        case .trackpad: return "hand.draw"
        case .directTouch: return "hand.point.up.left"
        }
    }
}

/// Color depth / bandwidth preset for remote screen sessions.
enum VNCColorQuality: String, CaseIterable, Identifiable, Sendable {
    case fast16Bit
    case sharp32Bit

    var id: String { rawValue }

    var label: String {
        switch self {
        case .fast16Bit: return "고속 (16비트)"
        case .sharp32Bit: return "선명 (32비트)"
        }
    }

    var shortTag: String {
        switch self {
        case .fast16Bit: return "16b"
        case .sharp32Bit: return "32b"
        }
    }

    var pixelFormat: RFBPixelFormat {
        switch self {
        case .fast16Bit: return .rgb565
        case .sharp32Bit: return .bgra32
        }
    }
}

/// Active modifier keys toggled from the compact on-screen modifier bar.
struct StickyModifiers: OptionSet, Sendable, Equatable {
    let rawValue: UInt8

    static let command = StickyModifiers(rawValue: 1 << 0)
    static let option = StickyModifiers(rawValue: 1 << 1)
    static let control = StickyModifiers(rawValue: 1 << 2)
    static let shift = StickyModifiers(rawValue: 1 << 3)

    var keySyms: [UInt32] {
        var result: [UInt32] = []
        if contains(.command) { result.append(RFBKeySym.commandLeft) }
        if contains(.option) { result.append(RFBKeySym.optionLeft) }
        if contains(.control) { result.append(RFBKeySym.controlLeft) }
        if contains(.shift) { result.append(RFBKeySym.shiftLeft) }
        return result
    }
}

extension RemoteTrustRequirement {
    /// Client-side RFB policy enforced by `RFBClient` before any credential is sent.
    var rfbTrustPolicy: RFBTrustPolicy {
        switch self {
        case .strictAppleARD: return .requireAppleARD
        case .allowLegacyVNC: return .allowVNCAuth
        case .allowUnauthenticated: return .allowUnauthenticated
        }
    }
}

extension RemoteHostProfile {
    func makeRFBAuthMethod(password: String) -> RFBAuthMethod {
        switch authKind {
        case .appleAccountARD:
            return .appleDH(username: username, password: password)
        case .vncPassword:
            return .vncPassword(password)
        case .none:
            return .none
        }
    }
}

/// Manages a live VNC session: connects `RFBClient`, drives `VNCMetalRenderer` partial updates,
/// coordinates Trackpad / Direct Touch pointer state, hardware + on-screen keyboard input, and clipboard sync.
@MainActor
@Observable
final class VNCSessionController {
    static let tailscaleRequiredMessage =
        "Tailscale 주소만 허용하도록 설정되어 연결을 막았습니다. 편집에서 Tailscale 주소로 바꾸거나 ‘Tailscale 주소만 허용’을 끄세요."
    private static let colorQualityDefaultsKey = "remotesudo.vnc.colorQuality"
    private static let perfLog = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "VNCPerf")

    let profile: RemoteHostProfile
    let renderer = VNCMetalRenderer()

    private(set) var connectionState: RFBConnectionState = .disconnected
    private(set) var remoteSize: CGSize = .zero
    private(set) var lastClipboardNotice: String?
    @ObservationIgnored private var connectStartedAt: ContinuousClock.Instant?
    @ObservationIgnored private var statisticsStart = ContinuousClock.now
    @ObservationIgnored private var previousDrawCount = 0
    @ObservationIgnored private var previousRxBytes = 0
    private(set) var connectElapsedMs: Int?
    private(set) var firstFrameElapsedMs: Int?
    private(set) var drawsPerSecond = 0
    private(set) var rxKilobytesPerSecond = 0
    @ObservationIgnored private(set) var framesReceived: Int = 0
    @ObservationIgnored private(set) var rectsReceived: Int = 0
    private(set) var renderedDraws: Int = 0
    private(set) var hasNonBlackPixels: Bool = false
    private(set) var rfbDebugLine: String = ""
    private(set) var serverPixelFormatSummary: String = ""

    var inputMode: VNCInputMode = .trackpad
    private(set) var colorQuality: VNCColorQuality
    var stickyModifiers: StickyModifiers = []
    /// Virtual cursor position in remote framebuffer pixels (used in Trackpad Mode).
    var cursorPosition: CGPoint = .zero
    var isSoftwareKeyboardVisible: Bool = false

    private(set) var needsLogin = false
    private(set) var loginNotice: String?
    private var client: RFBClient?
    var showDisplayHelp = false
    private var displayTask: Task<Void, Never>?
    private var eventTask: Task<Void, Never>?
    private var inputQueue = RFBInputQueue()
    private var inputTask: Task<Void, Never>?
    private var activeButtons: RFBPointerButtonMask = []
    private let passwordProvider: @MainActor (RemoteHostProfile) async throws -> String
    private let onConnected: @MainActor (UUID) -> Void
    private let transportFactory: @Sendable (String, UInt16, TimeInterval) -> any RFBTransport

    init(
        profile: RemoteHostProfile,
        passwordProvider: @escaping @MainActor (RemoteHostProfile) async throws -> String,
        onConnected: @escaping @MainActor (UUID) -> Void,
        transportFactory: @escaping @Sendable (String, UInt16, TimeInterval) -> any RFBTransport = { host, port, timeout in
            NWConnectionTransport(host: host, port: port, connectTimeoutSeconds: timeout)
        }
    ) {
        self.profile = profile
        self.passwordProvider = passwordProvider
        self.onConnected = onConnected
        self.transportFactory = transportFactory
        if let saved = UserDefaults.standard.string(forKey: Self.colorQualityDefaultsKey),
           let parsed = VNCColorQuality(rawValue: saved) {
            self.colorQuality = parsed
        } else {
            self.colorQuality = .fast16Bit
        }
    }

    func setColorQuality(_ quality: VNCColorQuality) {
        guard colorQuality != quality else { return }
        colorQuality = quality
        UserDefaults.standard.set(quality.rawValue, forKey: Self.colorQualityDefaultsKey)
        if isConnected {
            connect()
        }
    }

    var isConnected: Bool {
        if case .connected = connectionState { return true }
        return false
    }

    var debugTelemetrySummary: String? {
        guard isConnected else { return nil }
        let conn = connectElapsedMs.map { "연결 \($0)ms" } ?? "연결 —"
        let first = firstFrameElapsedMs.map { "첫화면 \($0)ms" } ?? "첫화면 대기"
        #if DEBUG
        let buildTag = "DBG"
        #else
        let buildTag = "REL"
        #endif
        return "[\(buildTag)] \(conn) · \(first) · \(drawsPerSecond) fps · \(rxKilobytesPerSecond) KB/s · \(colorQuality.shortTag) · F\(framesReceived)/R\(rectsReceived) | \(rfbDebugLine)"
    }

    var statusLabel: String {
        switch connectionState {
        case .disconnected: return "연결 끊김"
        case .connecting: return "\(profile.endpointSummary)에 연결 중…"
        case .authenticating: return "인증 중 · \(profile.authKind.koreanTitle)…"
        case .connected(let info):
            let width = remoteSize == .zero ? info.width : Int(remoteSize.width)
            let height = remoteSize == .zero ? info.height : Int(remoteSize.height)
            return "연결됨 · \(width)×\(height)"
        case .failed(let message): return message
        }
    }

    func connect(username: String? = nil, password suppliedPassword: String? = nil) {
        disconnect()

        // Fail closed before any socket is opened when the host policy demands a Tailscale peer.
        if profile.requireTailscalePeer && !profile.isTailscaleHost {
            connectionState = .failed(Self.tailscaleRequiredMessage)
            return
        }

        connectionState = .connecting
        var profile = self.profile
        if let username { profile.username = username.trimmingCharacters(in: .whitespacesAndNewlines) }
        if profile.authKind.requiresUsername && profile.username.isEmpty {
            needsLogin = true
            return
        }
        eventTask = Task { [weak self] in
            let password: String
            do {
                if let suppliedPassword {
                    password = suppliedPassword
                } else {
                    password = profile.authKind.requiresPassword
                        ? try await self?.passwordProvider(profile) ?? ""
                        : ""
                }
                if profile.authKind.requiresPassword && password.isEmpty {
                    throw RemoteCredentialError.missingPassword
                }
            } catch RemoteCredentialError.missingPassword {
                guard !Task.isCancelled else { return }
                self?.needsLogin = true
                return
            } catch {
                guard !Task.isCancelled else { return }
                self?.connectionState = .failed("암호를 가져오지 못했습니다. \(error.localizedDescription)")
                return
            }
            guard !Task.isCancelled, let self else { return }
            await self.run(profile: profile, password: password)
        }
    }

    private func run(profile: RemoteHostProfile, password: String) async {
        connectStartedAt = .now
        connectElapsedMs = nil
        firstFrameElapsedMs = nil
        previousRxBytes = 0
        rxKilobytesPerSecond = 0
        let config = RFBClientConfiguration(
            authMethod: profile.makeRFBAuthMethod(password: password),
            sharedSession: true,
            preferredPixelFormat: colorQuality.pixelFormat,
            encodings: [.zrle, .zlib, .copyRect, .raw, .desktopSize],
            trustPolicy: profile.trustRequirement.rfbTrustPolicy
        )

        let transport = transportFactory(profile.host, profile.port, 15)
        let newClient = RFBClient(transport: transport, configuration: config)
        client = newClient

        let stream = await newClient.events()
        guard !Task.isCancelled else { return }
        let connectTask = Task { try await newClient.connect() }
        defer { connectTask.cancel() }
        // The first event is the fresh client's disconnected snapshot.
        for await event in stream.dropFirst() {
            guard !Task.isCancelled, client === newClient else { return }
            handleEvent(event, from: newClient)
            switch event {
            case .stateChanged(.failed):
                let result = await connectTask.result
                let stage = await newClient.handshakeStage
                guard !Task.isCancelled, client === newClient else { return }
                if case .failure(let error as RFBError) = result {
                    explainFailure(error, stage: stage)
                }
                client = nil
                return
            case .stateChanged(.disconnected):
                client = nil
                return
            default: break
            }
        }
    }

    private func explainFailure(_ error: RFBError, stage: RFBClient.HandshakeStage) {
        switch error {
        case .authenticationFailed, .invalidCredentials:
            loginNotice = "로그인하지 못했습니다. 계정과 암호, Mac의 화면 공유 허용 사용자를 확인하세요."
            needsLogin = profile.authKind.requiresPassword
        case .unexpectedEOF, .connectionClosed:
            switch stage {
            case .banner, .securityOffer, .challenge:
                connectionState = .failed("로그인 정보를 보내기 전에 연결이 끊겼습니다. 아래 주소와 포트가 Mac의 화면 공유 설정과 일치하는지 확인하세요.")
            case .loginResult:
                let message = "Mac에서 로그인 결과를 받기 전에 연결이 끊겼습니다. 계정과 화면 공유 권한을 확인한 뒤 다시 시도하세요."
                connectionState = .failed(message)
                loginNotice = message
                needsLogin = profile.authKind.requiresPassword
            case .desktop:
                connectionState = .failed("로그인 후 Mac 화면 정보를 받는 중에 연결이 끊겼습니다. Mac에서 화면 공유 상태를 확인하세요.")
            }
        case .connectionTimeout:
            connectionState = .failed("Mac의 응답 시간이 초과됐습니다. Mac을 깨우고 네트워크와 화면 공유 설정을 확인하세요.")
        case .unsupportedSecurityTypes:
            connectionState = .failed("이 Mac에서 선택한 인증 방식을 지원하지 않습니다. 연결 편집에서 인증 방식을 확인하세요.")
        default: break
        }
    }

    func disconnect() {
        displayTask?.cancel()
        displayTask = nil
        showDisplayHelp = false
        inputTask?.cancel()
        inputTask = nil
        inputQueue = RFBInputQueue()
        eventTask?.cancel()
        eventTask = nil
        needsLogin = false
        loginNotice = nil
        remoteSize = .zero
        isSoftwareKeyboardVisible = false
        stickyModifiers = []
        activeButtons = []

        let existing = client
        client = nil
        framesReceived = 0
        rectsReceived = 0
        renderedDraws = 0
        drawsPerSecond = 0
        rxKilobytesPerSecond = 0
        previousDrawCount = 0
        previousRxBytes = 0
        connectStartedAt = nil
        connectElapsedMs = nil
        firstFrameElapsedMs = nil
        statisticsStart = .now
        hasNonBlackPixels = false
        rfbDebugLine = ""
        serverPixelFormatSummary = ""
        renderer.transform.reset()
        renderer.clearTexture()
        connectionState = .disconnected

        if let existing {
            Task { await existing.disconnect() }
        }
    }

    func resetZoom() {
        renderer.transform.reset()
    }

    func requestFullRefresh() {
        guard let client else { return }
        Task { [weak self] in
            try? await client.requestFramebufferUpdate(incremental: false)
            try? await Task.sleep(for: .milliseconds(300))
            if let self {
                self.rfbDebugLine = await client.debugSnapshot()
            }
        }
    }

    func switchEncodingsAndRefresh(_ encodings: [RFBEncoding]) {
        guard let client else { return }
        Task { [weak self] in
            try? await client.setEncodings(encodings)
            try? await client.requestFramebufferUpdate(incremental: false)
            try? await Task.sleep(for: .milliseconds(300))
            if let self {
                self.rfbDebugLine = await client.debugSnapshot()
            }
        }
    }

    // MARK: - Pointer & Touch Actions

    func moveCursor(by deltaInViewPoints: CGSize) {
        guard remoteSize.width > 0, remoteSize.height > 0 else { return }
        let contentRect = renderer.transform.contentRect
        let scaleX = contentRect.width > 0 ? remoteSize.width / contentRect.width : 1.0
        let scaleY = contentRect.height > 0 ? remoteSize.height / contentRect.height : 1.0
        let nextX = min(max(cursorPosition.x + deltaInViewPoints.width * scaleX, 0), remoteSize.width - 1)
        let nextY = min(max(cursorPosition.y + deltaInViewPoints.height * scaleY, 0), remoteSize.height - 1)
        cursorPosition = CGPoint(x: nextX, y: nextY)
        renderer.transform.reveal(cursorPosition)
        enqueue(.motion(activeButtons, Int(nextX.rounded()), Int(nextY.rounded())))
    }

    func setCursorPosition(_ remotePoint: CGPoint, buttons: RFBPointerButtonMask? = nil) {
        guard remoteSize.width > 0, remoteSize.height > 0 else { return }
        let clamped = CGPoint(
            x: min(max(remotePoint.x, 0), remoteSize.width - 1),
            y: min(max(remotePoint.y, 0), remoteSize.height - 1)
        )
        cursorPosition = clamped
        if let buttons {
            activeButtons = buttons
        }
        let x = Int(clamped.x.rounded()), y = Int(clamped.y.rounded())
        enqueue(buttons == nil ? .motion(activeButtons, x, y) : .pointer(activeButtons, x, y))
    }

    func click(button: RFBPointerButtonMask, at remotePoint: CGPoint? = nil, count: Int = 1) {
        let target = remotePoint ?? cursorPosition
        cursorPosition = target
        let x = Int(target.x.rounded()), y = Int(target.y.rounded())
        for _ in 0..<count {
            enqueue(.pointer(button, x, y))
            enqueue(.pointer([], x, y))
        }
    }

    func beginDrag(button: RFBPointerButtonMask = .left, at remotePoint: CGPoint? = nil) {
        let target = remotePoint ?? cursorPosition
        setCursorPosition(target, buttons: button)
    }

    func endDrag() {
        activeButtons = []
        enqueue(.pointer([], Int(cursorPosition.x.rounded()), Int(cursorPosition.y.rounded())))
    }

    func scroll(deltaX: CGFloat, deltaY: CGFloat, at remotePoint: CGPoint? = nil) {
        let target = remotePoint ?? cursorPosition
        var mask: RFBPointerButtonMask = []
        if deltaY > 0 {
            mask.insert(.scrollUp)
        } else if deltaY < 0 {
            mask.insert(.scrollDown)
        }
        if deltaX > 0 {
            mask.insert(.scrollLeft)
        } else if deltaX < 0 {
            mask.insert(.scrollRight)
        }
        guard !mask.isEmpty else { return }
        let x = Int(target.x.rounded()), y = Int(target.y.rounded())
        enqueue(.pointer(mask.union(activeButtons), x, y))
        enqueue(.pointer(activeButtons, x, y))
    }

    private func enqueue(_ event: RFBInputQueue.Event) {
        guard isConnected, let client else { return }
        inputQueue.append(event)
        guard inputTask == nil else { return }
        inputTask = Task { [weak self] in
            guard let self else { return }
            defer { if self.client === client { self.inputTask = nil } }
            while !Task.isCancelled, self.client === client, !self.inputQueue.isEmpty {
                do { try await client.sendInput(self.inputQueue.drain()) }
                catch {
                    guard !Task.isCancelled, self.client === client else { return }
                    self.disconnect()
                    self.connectionState = .failed("입력을 전송하지 못했습니다. 다시 연결하세요.")
                    return
                }
            }
        }
    }

    // MARK: - Keyboard Actions

    func toggleModifier(_ modifier: StickyModifiers) {
        let isNowActive: Bool
        if stickyModifiers.contains(modifier) {
            stickyModifiers.remove(modifier)
            isNowActive = false
        } else {
            stickyModifiers.insert(modifier)
            isNowActive = true
        }
        for sym in modifier.keySyms {
            sendRawKeyEvent(keySym: sym, down: isNowActive)
        }
    }

    func sendRawKeyEvent(keySym: UInt32, down: Bool) {
        enqueue(.key(keySym, down))
    }

    func sendControlArrow(_ key: UInt32) {
        for event in RFBTrackpad.shortcut(key, controlHeld: stickyModifiers.contains(.control)) {
            enqueue(event)
        }
    }

    func tapKey(keySym: UInt32) {
        typeKeys([keySym])
    }

    func typeText(_ text: String) {
        typeKeys(text.unicodeScalars.compactMap { RFBKeySym.fromUnicodeScalar($0) })
    }

    private func typeKeys(_ symbols: [UInt32]) {
        for sym in symbols {
            enqueue(.key(sym, true))
            enqueue(.key(sym, false))
        }
        for modifier in stickyModifiers.keySyms { enqueue(.key(modifier, false)) }
        stickyModifiers = []
    }

    // MARK: - Clipboard Sync

    func pushLocalClipboardToRemote() {
        guard let text = UIPasteboard.general.string, !text.isEmpty, let client else {
            showClipboardNotice("클립보드가 비어 있습니다")
            return
        }
        Task {
            try? await client.sendClientCutText(text)
        }
        showClipboardNotice("클립보드를 Mac으로 보냈습니다")
    }

    private func showClipboardNotice(_ message: String) {
        lastClipboardNotice = message
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.2))
            if self?.lastClipboardNotice == message {
                self?.lastClipboardNotice = nil
            }
        }
    }

    // MARK: - Event Handling

    private func monitorFirstFrame(_ client: RFBClient) {
        displayTask?.cancel()
        displayTask = Task { [weak self] in
            // If ZRLE stalls with zero frames after 4s, switch to compressed Zlib (never uncompressed Raw).
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled, let self, self.client === client, self.isConnected else { return }
            if self.framesReceived == 0 {
                try? await client.setEncodings([.zlib, .copyRect, .raw, .desktopSize])
                try? await client.requestFramebufferUpdate(incremental: false)
            }
            try? await Task.sleep(for: .seconds(6))
            guard !Task.isCancelled, self.client === client, self.isConnected,
                  !self.hasNonBlackPixels else { return }
            self.showDisplayHelp = true
        }
    }

    private func handleEvent(_ event: RFBEvent, from client: RFBClient) {
        switch event {
        case .stateChanged(let newState):
            connectionState = newState
            if case .connected(let info) = newState {
                if let started = connectStartedAt {
                    let ms = Int((ContinuousClock.now - started) / .milliseconds(1))
                    connectElapsedMs = ms
                    Self.perfLog.notice("VNC connected in \(ms, privacy: .public)ms (\(info.width, privacy: .public)x\(info.height, privacy: .public), \(self.colorQuality.shortTag, privacy: .public))")
                }
                let pf = info.serverPixelFormat
                serverPixelFormatSummary = "pf:\(pf.bitsPerPixel)b/\(pf.depth)d/\(pf.isBigEndian ? "BE" : "LE")/r\(pf.redShift)g\(pf.greenShift)b\(pf.blueShift)"
                onConnected(profile.id)
                monitorFirstFrame(client)
            } else {
                displayTask?.cancel()
                showDisplayHelp = false
            }

        case .framebufferResized(let width, let height):
            remoteSize = CGSize(width: width, height: height)
            cursorPosition = CGPoint(x: CGFloat(width) * 0.5, y: CGFloat(height) * 0.5)
            renderer.handleResize(width: width, height: height, framebuffer: client.framebuffer)
            renderedDraws = renderer.drawCount

        case .framebufferUpdated(let rects):
            framesReceived &+= 1
            rectsReceived &+= rects.count
            if !hasNonBlackPixels {
                hasNonBlackPixels = client.framebuffer.hasNonBlackSample()
                if hasNonBlackPixels {
                    if let started = connectStartedAt, firstFrameElapsedMs == nil {
                        let ms = Int((ContinuousClock.now - started) / .milliseconds(1))
                        firstFrameElapsedMs = ms
                        Task { [weak self] in
                            let rx = await client.totalBytesRead()
                            let snap = await client.debugSnapshot()
                            guard let self, self.client === client else { return }
                            Self.perfLog.notice("VNC first frame in \(ms, privacy: .public)ms (rx=\(rx, privacy: .public)B, \(self.colorQuality.shortTag, privacy: .public), \(snap, privacy: .public))")
                        }
                    }
                    displayTask?.cancel()
                    showDisplayHelp = false
                }
            }
            renderer.uploadDirtyRects(rects, from: client.framebuffer)
            let elapsed = ContinuousClock.now - statisticsStart
            if elapsed >= .seconds(1) {
                let seconds = Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
                renderedDraws = renderer.drawCount
                drawsPerSecond = Int((Double(renderedDraws - previousDrawCount) / seconds).rounded())
                previousDrawCount = renderedDraws
                statisticsStart = .now
                Task { [weak self] in
                    let rx = await client.totalBytesRead()
                    let snapshot = await client.debugSnapshot()
                    guard let self, self.client === client else { return }
                    let delta = max(0, rx - self.previousRxBytes)
                    self.previousRxBytes = rx
                    self.rxKilobytesPerSecond = Int((Double(delta) / 1024.0 / seconds).rounded())
                    self.rfbDebugLine = snapshot
                }
            }

        case .clipboardUpdated(let text):
            UIPasteboard.general.string = text
            showClipboardNotice("Mac 클립보드를 받았습니다")

        case .bell:
            let generator = UINotificationFeedbackGenerator()
            generator.notificationOccurred(.warning)
        }
    }
}

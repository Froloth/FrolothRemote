import Foundation
import KcSecretDomain
import KcSecretProtocol
import Observation
import RFBKit
import RemoteSudoSwiftail
import UIKit

/// Manages the iOS/iPadOS in-process Swiftail tailnet node so RemoteSudo can connect to Macs
/// for screen control and display resolution changes without installing or enabling `Tailscale.app`.
@MainActor
@Observable
final class IOSSwiftailManager {
    private static let autoStartDefaultsKey = "remotesudo.ios.swiftail.autoStart"

    private(set) var snapshot = SwiftailClientSnapshot()
    private(set) var lastActionNotice: String?
    private(set) var isResetting = false
    /// Monotonically incremented presentation request consumed once by `SwiftailStatusBannerView`.
    private(set) var loginPresentationRequest: LoginPresentationRequest?

    struct LoginPresentationRequest: Equatable, Identifiable {
        let id = UUID()
        let url: URL
    }

    @ObservationIgnored private let clientNode: SwiftailClientNode
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private var pendingOpenLoginSheet = false
    @ObservationIgnored private var waitingForURLDifferentFrom: URL?
    @ObservationIgnored private var loginWaitTimeoutTask: Task<Void, Never>?
    @ObservationIgnored var onBecameReady: (@MainActor () -> Void)?

    init(deviceID: UUID, defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let stateDir = appSupport
            .appendingPathComponent("RemoteSudo", isDirectory: true)
            .appendingPathComponent("swiftail-state", isDirectory: true)
        let prefix = UIDevice.current.userInterfaceIdiom == .pad ? "remotesudo-ipad" : "remotesudo-iphone"
        let shortID = String(deviceID.uuidString.replacingOccurrences(of: "-", with: "").prefix(6)).lowercased()
        let hostname = "\(prefix)-\(shortID)"

        let client = SwiftailClientNode(stateDirectory: stateDir, hostname: hostname)
        self.clientNode = client
        client.setSnapshotObserver { [weak self] next in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let wasReady = self.snapshot.isReadyForConnections
                self.snapshot = next
                if next.state == .needsLogin, let url = next.loginURL {
                    if self.pendingOpenLoginSheet, url != self.waitingForURLDifferentFrom {
                        self.pendingOpenLoginSheet = false
                        self.waitingForURLDifferentFrom = nil
                        self.loginWaitTimeoutTask?.cancel()
                        self.loginWaitTimeoutTask = nil
                        self.lastActionNotice = nil
                        self.loginPresentationRequest = LoginPresentationRequest(url: url)
                    }
                } else if next.state == .running || next.state == .needsMachineAuth {
                    self.pendingOpenLoginSheet = false
                    self.waitingForURLDifferentFrom = nil
                    self.loginWaitTimeoutTask?.cancel()
                    self.loginWaitTimeoutTask = nil
                    self.loginPresentationRequest = nil
                }
                if !wasReady && next.isReadyForConnections {
                    self.lastActionNotice = nil
                    self.onBecameReady?()
                }
            }
        }
    }

    var isAutoStartEnabled: Bool {
        defaults.object(forKey: Self.autoStartDefaultsKey) as? Bool ?? true
    }

    var isStopped: Bool {
        snapshot.state == .stopped || snapshot.state == .failed
    }

    var statusTitle: String {
        switch snapshot.state {
        case .running:
            if snapshot.tailnetLockSigningCommand != nil { return "Tailnet Lock 서명 필요" }
            if snapshot.tailnetLockIssue != nil { return "Tailnet Lock 확인 필요" }
            return "내장 Swiftail 연결됨"
        case .needsLogin:
            return "Swiftail 로그인 필요"
        case .needsMachineAuth:
            return "기기 승인 대기"
        case .starting:
            return "Swiftail 연결 중…"
        case .stopped:
            return "Swiftail 꺼짐"
        case .failed:
            return "Swiftail 오류"
        }
    }

    var hasRegisteredIdentity: Bool {
        clientNode.hasRegisteredIdentity
    }

    var isWaitingForFreshLoginURL: Bool {
        pendingOpenLoginSheet
    }

    func startIfEnabled() {
        // Only auto-start when this device already completed Tailscale registration once;
        // otherwise wait until the user taps "Swiftail 로그인" so the AuthURL is always fresh.
        guard isAutoStartEnabled, clientNode.hasRegisteredIdentity else { return }
        start()
    }

    func consumeLoginPresentationRequest() -> LoginPresentationRequest? {
        defer { loginPresentationRequest = nil }
        return loginPresentationRequest
    }

    func loginSheetDidDismiss() {
        loginPresentationRequest = nil
        pendingOpenLoginSheet = false
        waitingForURLDifferentFrom = nil
        loginWaitTimeoutTask?.cancel()
        loginWaitTimeoutTask = nil
        if snapshot.tailnetLockSigningCommand != nil {
            lastActionNotice = "기기 등록은 완료되었습니다. 이 iPad가 아니라 서명 기기(Mac)에서 아래 명령을 실행하면 바로 연결됩니다."
        } else if !snapshot.isReadyForConnections {
            lastActionNotice = "로그인이 완료되지 않았습니다. ‘재로그인’ 또는 ‘기기 초기화 후 재로그인’을 시도하세요."
        }
    }

    func beginLogin(forceRefresh: Bool = false) {
        guard !isResetting else { return }
        lastActionNotice = nil
        if isStopped {
            armLoginWait(differentFrom: nil)
            start()
            return
        }
        if snapshot.state == .needsLogin, let url = snapshot.loginURL {
            if forceRefresh || snapshot.isLoginURLStale() {
                armLoginWait(differentFrom: url)
                lastActionNotice = "새 로그인 링크를 요청하는 중입니다…"
                clientNode.requestFreshLogin()
            } else {
                pendingOpenLoginSheet = false
                waitingForURLDifferentFrom = nil
                loginPresentationRequest = LoginPresentationRequest(url: url)
            }
            return
        }
        if snapshot.state == .running || snapshot.state == .needsMachineAuth {
            armLoginWait(differentFrom: snapshot.loginURL)
            lastActionNotice = "새 로그인 링크를 요청하는 중입니다…"
            clientNode.requestFreshLogin()
            return
        }
        armLoginWait(differentFrom: nil)
    }

    func resetAndLogin() {
        guard !isResetting else { return }
        isResetting = true
        loginPresentationRequest = nil
        lastActionNotice = "기기 등록 정보를 초기화하고 새 로그인 링크를 요청합니다…"
        Task { [weak self] in
            guard let self else { return }
            defer { self.isResetting = false }
            do {
                try await self.clientNode.resetIdentity()
                self.armLoginWait(differentFrom: nil)
                self.start()
            } catch {
                self.pendingOpenLoginSheet = false
                self.lastActionNotice = "기기 등록 정보를 초기화하지 못했습니다: \(error.localizedDescription)"
            }
        }
    }

    private func armLoginWait(differentFrom oldURL: URL?) {
        pendingOpenLoginSheet = true
        waitingForURLDifferentFrom = oldURL
        loginWaitTimeoutTask?.cancel()
        loginWaitTimeoutTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(15))
            guard !Task.isCancelled, let self, self.pendingOpenLoginSheet else { return }
            self.pendingOpenLoginSheet = false
            self.waitingForURLDifferentFrom = nil
            self.lastActionNotice = "새 로그인 링크 응답이 지연되었습니다. ‘초기화 후 재로그인’을 눌러 다시 시도하세요."
        }
    }

    func start() {
        defaults.set(true, forKey: Self.autoStartDefaultsKey)
        do {
            try clientNode.start()
            lastActionNotice = nil
        } catch {
            lastActionNotice = "내장 Swiftail을 시작하지 못했습니다: \(error.localizedDescription)"
        }
    }

    func stop() {
        defaults.set(false, forKey: Self.autoStartDefaultsKey)
        clientNode.stop()
        lastActionNotice = nil
    }

    func toggle() {
        if isStopped {
            start()
        } else {
            stop()
        }
    }

    func resetTailnetLockState() {
        guard !isResetting else { return }
        isResetting = true
        Task { [weak self] in
            guard let self else { return }
            defer { self.isResetting = false }
            do {
                try await self.clientNode.resetTailnetLockState()
                try self.clientNode.start()
                self.lastActionNotice = "Tailnet Lock 상태를 초기화하고 다시 연결하는 중입니다."
            } catch {
                self.lastActionNotice = "Tailnet Lock 상태를 초기화하지 못했습니다: \(error.localizedDescription)"
            }
        }
    }

    func copySigningCommand() {
        guard let command = snapshot.tailnetLockSigningCommand else { return }
        UIPasteboard.general.string = command
        lastActionNotice = "서명 명령을 복사했습니다. Mac 터미널에서 실행하면 자동으로 연결됩니다."
    }

    /// Creates an `RFBTransport` routed through in-process Swiftail when connected for Tailscale
    /// hosts, or OS `NWConnectionTransport` for LAN hosts / when Swiftail is stopped.
    nonisolated func makeTransport(
        host: String,
        port: UInt16,
        connectTimeoutSeconds: TimeInterval
    ) -> any RFBTransport {
        if let swiftailTransport = clientNode.makeRFBTransportIfAvailable(
            host: host,
            port: port,
            connectTimeoutSeconds: connectTimeoutSeconds
        ) {
            return swiftailTransport
        }
        return NWConnectionTransport(
            host: host,
            port: port,
            connectTimeoutSeconds: connectTimeoutSeconds
        )
    }

    func sendDisplayControlPacket(
        _ packet: DisplayControl.Packet,
        host: String,
        request: DisplayControl.Request,
        macKey: Data
    ) async throws -> DisplayControl.Result {
        try await clientNode.sendDisplayControlPacket(
            packet,
            host: host,
            request: request,
            macKey: macKey
        )
    }
}

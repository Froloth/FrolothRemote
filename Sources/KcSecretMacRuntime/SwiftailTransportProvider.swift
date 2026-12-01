#if os(macOS)
import CoreGraphics
import Foundation
import KcSecretProtocol
import Swiftail
import SwiftailBase
import SwiftailCertificates
import SwiftailLoopback
import SwiftailPairing

public enum SwiftailLifecycleState: String, Codable, Equatable, Sendable {
    case stopped
    case starting
    case needsLogin = "needs_login"
    case needsMachineAuth = "needs_machine_auth"
    case running
    case failed
}

public struct SwiftailNodeSnapshot: Equatable, Sendable {
    public let state: SwiftailLifecycleState
    public let loginURL: URL?
    public let fqdn: String?
    public let certDomains: [String]
    public let peerCount: Int
    public let lastError: String?

    public init(
        state: SwiftailLifecycleState = .stopped,
        loginURL: URL? = nil,
        fqdn: String? = nil,
        certDomains: [String] = [],
        peerCount: Int = 0,
        lastError: String? = nil
    ) {
        self.state = state
        self.loginURL = loginURL
        self.fqdn = fqdn
        self.certDomains = certDomains
        self.peerCount = peerCount
        self.lastError = lastError
    }
}

public enum SwiftailTransportError: Error, Equatable, CustomStringConvertible {
    case nodeNotRunning
    case invalidAddress(String)
    case directoryPermissionFailed(String)
    case missingFQDN

    public var description: String {
        switch self {
        case .nodeNotRunning:
            return "Swiftail in-process tailnet node is not running."
        case let .invalidAddress(raw):
            return "Invalid tailnet IP address: \(raw)"
        case let .directoryPermissionFailed(reason):
            return "Failed to prepare 0700 Swiftail state directory: \(reason)"
        case .missingFQDN:
            return "Swiftail node does not have a MagicDNS FQDN yet."
        }
    }
}

/// In-process `oozoofrog/Swiftail` transport provider for `KCSecretMac`.
/// Runs a pure Swift 6 Tailscale tailnet node (`.inProcess`) with 0700 state directory,
/// exposes `.needsLogin(url)` events, supports `whoIs` peer verification, and provides
/// hooks for `SwiftailPairing` (Phase 4) and `SwiftailCertificates` (Phase 3 Passkey HTTPS).
public final class SwiftailTransportProvider: TransportProvider, @unchecked Sendable {
    public let configuration: SwiftailTransportConfiguration
    public let stateDirectory: URL
    public let pairingDirectory: URL

    private let lock = NSLock()
    private var snapshot = SwiftailNodeSnapshot()
    private var node: TailnetNode?
    private var runTask: Task<Void, Never>?
    private var eventTask: Task<Void, Never>?
    private var onSnapshotChange: (@Sendable (SwiftailNodeSnapshot) -> Void)?

    public static func defaultStateDirectory() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("swiftail-state", isDirectory: true)
    }

    public static func defaultPairingDirectory() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("swiftail-pairing", isDirectory: true)
    }

    public init(
        configuration: SwiftailTransportConfiguration = SwiftailTransportConfiguration(),
        stateDirectory: URL = SwiftailTransportProvider.defaultStateDirectory(),
        pairingDirectory: URL = SwiftailTransportProvider.defaultPairingDirectory(),
        onSnapshotChange: (@Sendable (SwiftailNodeSnapshot) -> Void)? = nil
    ) {
        self.configuration = configuration
        self.stateDirectory = stateDirectory
        self.pairingDirectory = pairingDirectory
        self.onSnapshotChange = onSnapshotChange
    }

    deinit {
        stop()
    }

    public var kind: TransportKind { .swiftailInProcess }

    public var isConfigured: Bool {
        currentSnapshot().state == .running
    }

    public func currentSnapshot() -> SwiftailNodeSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return snapshot
    }

    public func setSnapshotObserver(_ observer: (@Sendable (SwiftailNodeSnapshot) -> Void)?) {
        lock.lock()
        self.onSnapshotChange = observer
        lock.unlock()
    }

    /// Starts the in-process `TailnetNode` (`.inProcess`) and streams state/loginURL/FQDN updates.
    public func start(authKey: String? = nil) throws {
        lock.lock()
        if node != nil {
            lock.unlock()
            return
        }
        lock.unlock()

        do {
            try FileManager.default.createDirectory(
                at: stateDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stateDirectory.path)
        } catch {
            throw SwiftailTransportError.directoryPermissionFailed(error.localizedDescription)
        }

        let nodeConfig = NodeConfiguration(
            stateDirectory: stateDirectory,
            hostname: configuration.hostname,
            authKey: authKey
        )
        let createdNode = try TailnetNode(configuration: nodeConfig, device: .inProcess)

        updateSnapshot(SwiftailNodeSnapshot(state: .starting))

        let runner = Task { [weak self] in
            do {
                try await createdNode.run()
                self?.updateSnapshot(SwiftailNodeSnapshot(state: .stopped))
            } catch is CancellationError {
                self?.updateSnapshot(SwiftailNodeSnapshot(state: .stopped))
            } catch {
                self?.updateSnapshot(SwiftailNodeSnapshot(state: .failed, lastError: String(describing: error)))
            }
        }

        let observer = Task { [weak self] in
            for await event in createdNode.events {
                guard let self else { break }
                let status = await createdNode.status
                self.applyNodeStatus(status, event: event)
            }
        }

        lock.lock()
        self.node = createdNode
        self.runTask = runner
        self.eventTask = observer
        lock.unlock()
    }

    public func stop() {
        lock.lock()
        let rTask = runTask
        let eTask = eventTask
        runTask = nil
        eventTask = nil
        node = nil
        lock.unlock()

        eTask?.cancel()
        rTask?.cancel()
        updateSnapshot(SwiftailNodeSnapshot(state: .stopped))
    }

    /// Looks up a tailnet peer's verified identity via `TailnetNode.whoIs(_:)`.
    public func whoIs(ipAddress rawIP: String) async throws -> TailnetPeerIdentity? {
        guard let activeNode = activeNode() else {
            throw SwiftailTransportError.nodeNotRunning
        }
        guard let parsed = IPAddress(rawIP) else {
            throw SwiftailTransportError.invalidAddress(rawIP)
        }
        guard let peer = await activeNode.whoIs(parsed) else {
            return nil
        }
        return TailnetPeerIdentity(
            nodeName: peer.computedName,
            dnsName: peer.name,
            userLogin: peer.loginName,
            tailnetIP: rawIP
        )
    }

    /// Creates a `SwiftailPairing.PairingHost` bound to the active `.inProcess` node (Phase 4 iPhone pairing).
    public func makePairingHost(
        port: UInt16 = 4747,
        decide: @escaping @Sendable (PairingRequest) async -> Bool
    ) async throws -> PairingHost {
        guard let activeNode = activeNode() else {
            throw SwiftailTransportError.nodeNotRunning
        }
        return try await PairingHost(
            node: activeNode,
            port: port,
            storeDirectory: pairingDirectory,
            decide: decide
        )
    }

    /// Creates a `SwiftailCertificates.CertificateManager` for automatic `ts.net` ACME DNS-01 TLS (Phase 3 Passkey HTTPS).
    public func makeCertificateManager(
        configuration certConfig: CertificateConfiguration = CertificateConfiguration()
    ) throws -> CertificateManager {
        guard let activeNode = activeNode() else {
            throw SwiftailTransportError.nodeNotRunning
        }
        return try CertificateManager(node: activeNode, configuration: certConfig)
    }

    /// Creates a `SwiftailLoopback.LoopbackBridge` forwarding authenticated tailnet connections to a `127.0.0.1` listener.
    public func makeLoopbackBridge() throws -> LoopbackBridge {
        guard let activeNode = activeNode() else {
            throw SwiftailTransportError.nodeNotRunning
        }
        return LoopbackBridge(node: activeNode)
    }

    /// Generates a QR code `CGImage` for a `SwiftailPairing.PairingOffer` using a custom app base URL.
    public static func renderPairingQRCode(
        offer: PairingOffer,
        baseURL: URL = URL(string: "kc-secret://pair")!
    ) -> CGImage? {
        offer.qrCode(base: baseURL)
    }

    public func resolveEndpoint() throws -> TransportEndpoint {
        let snap = currentSnapshot()
        guard snap.state == .running else {
            throw SwiftailTransportError.nodeNotRunning
        }
        guard let fqdn = snap.fqdn, !fqdn.isEmpty else {
            throw SwiftailTransportError.missingFQDN
        }
        let hasCertDomain = !snap.certDomains.isEmpty
        return TransportEndpoint(
            kind: .swiftailInProcess,
            url: "https://\(fqdn)",
            tailnetDNSName: fqdn,
            supportsPasskey: hasCertDomain && configuration.enableAutomaticACMETLS,
            supportsAutomaticACMETLS: hasCertDomain && configuration.enableAutomaticACMETLS,
            supportsPushNotifications: false
        )
    }

    // MARK: - Private

    private func activeNode() -> TailnetNode? {
        lock.lock()
        defer { lock.unlock() }
        return node
    }

    private func applyNodeStatus(_ status: NodeStatus, event: NodeEvent) {
        let mappedState: SwiftailLifecycleState
        var loginURL: URL?
        switch status.state {
        case .starting:
            mappedState = .starting
        case let .needsLogin(url):
            mappedState = .needsLogin
            loginURL = url
        case .needsMachineAuth:
            mappedState = .needsMachineAuth
        case .running:
            mappedState = .running
        }
        if case let .stateChanged(.needsLogin(url)) = event {
            loginURL = url
        }
        updateSnapshot(
            SwiftailNodeSnapshot(
                state: mappedState,
                loginURL: loginURL,
                fqdn: status.fqdn,
                certDomains: status.certDomains,
                peerCount: status.peerCount,
                lastError: nil
            )
        )
    }

    private func updateSnapshot(_ next: SwiftailNodeSnapshot) {
        lock.lock()
        self.snapshot = next
        let observer = onSnapshotChange
        lock.unlock()
        observer?(next)
    }
}
#endif

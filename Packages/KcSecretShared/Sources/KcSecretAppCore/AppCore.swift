import Foundation
import KcSecretCrypto
import KcSecretProtocol
import KcSecretStorage
import Observation

@MainActor @Observable
public final class AppCore {
    public let status: StatusFeed
    public let sync: SyncService
    public let vault: VaultSession
    public let inbox: ApprovalInbox
    public let proxyAuth: ProxyAuthClient
    public let transportSelector: RelayTransportSelector
    public let trustedDirectory: TrustedDeviceDirectory

    public var settings: DeviceSettings {
        get { settingsState.value }
        set {
            settingsState.value = newValue
            transportSelector.isCloudKitEnabled = newValue.cloudKitSyncEnabled
            settingsStore.save(newValue)
        }
    }

    private let settingsState: SettingsState
    private let identity: DeviceIdentity
    private let settingsStore: any DeviceSettingsStore
    private let companion: (any CompanionLink)?
    @ObservationIgnored private var listeningToCompanion = false

    public init(
        vault store: EncryptedVaultStore,
        identity: DeviceIdentity,
        authenticator: any UserPresenceAuthenticator,
        approvalAuthenticator: (any UserPresenceAuthenticator)? = nil,
        clipboard: any SecretClipboard,
        settingsStore: any DeviceSettingsStore,
        transportSelector: RelayTransportSelector = .init(cloudKitTransport: CloudKitPrivateDatabaseTransport()),
        trustedDirectory: TrustedDeviceDirectory = TrustedDeviceDirectory(),
        companion: (any CompanionLink)? = nil,
        onBeforeSync: (@Sendable () throws -> Void)? = nil,
        requestProxyApproval: ProxyAuthClient.RequestApproval? = nil
    ) {
        let settingsState = SettingsState(settingsStore.load())
        let status = StatusFeed()
        let sync = SyncService(
            vault: store, identity: identity, trustedDirectory: trustedDirectory, transportSelector: transportSelector,
            status: status, onBeforeSync: onBeforeSync
        )
        let vault = VaultSession(vault: store, authenticator: authenticator, clipboard: clipboard, sync: sync)
        self.identity = identity
        self.settingsState = settingsState
        self.settingsStore = settingsStore
        self.transportSelector = transportSelector
        self.trustedDirectory = trustedDirectory
        self.status = status
        self.companion = companion
        self.sync = sync
        self.vault = vault
        self.inbox = ApprovalInbox(
            vault: store, identity: identity, authenticator: approvalAuthenticator ?? authenticator,
            trustedDirectory: trustedDirectory,
            transportSelector: transportSelector, settings: { settingsState.value }, companion: companion, status: status
        )
        self.proxyAuth = ProxyAuthClient(identity: identity, requestApproval: requestProxyApproval ?? { request in
            try await ProxyAuthClient.cloudKitApproval(request, selector: transportSelector, directory: trustedDirectory)
        })
        transportSelector.isCloudKitEnabled = settingsState.value.cloudKitSyncEnabled
        sync.onSyncCompleted = { [weak self] in
            guard let self else { return }
            if self.vault.isUnlocked { self.vault.reload() }
            if self.identity.deviceClass == .iPhone { self.sendCompanionSnapshot() }
        }
    }

    /// Uses the system-paired companion channel supplied by the platform adapter.
    /// The caller owns the listener lifetime and cancels it when the platform session ends.
    public func listenToCompanion() async {
        guard let companion, !listeningToCompanion else { return }
        listeningToCompanion = true
        defer { listeningToCompanion = false }
        for await message in companion.incoming {
            guard !Task.isCancelled else { return }
            do {
                try await handleCompanion(message)
            } catch {
                status.post(.error, error.localizedDescription)
            }
        }
    }

    /// Registers a QR/SAS peer only after the user confirms the bilateral code.
    @discardableResult
    public func registerManualPeer(
        _ peer: DeviceKeyDescriptor,
        pairingID: UUID,
        confirm: @MainActor (String) async -> Bool
    ) async throws -> Bool {
        guard peer.deviceID != identity.id else { return false }
        let localKey = try identity.signer.publicKeyX963()
        let isMac = identity.deviceClass == .mac
        let code = try PairingHandshakeSAS.compute(
            macPublicKey: isMac ? localKey : peer.publicKeyX963,
            iosPublicKey: isMac ? peer.publicKeyX963 : localKey,
            pairingID: pairingID
        )
        guard await confirm(code) else { return false }
        try Task.checkCancellation()
        guard let transport = transportSelector.activeTransport() else { return false }
        return try await trustedDirectory.publishSelfIfNeeded(peer, force: true, via: transport)
    }

    private func handleCompanion(_ message: CompanionMessage) async throws {
        switch message {
        case let .syncState(pending, enabled, timestamp):
            guard identity.deviceClass == .watch else { return }
            if let enabled, settings.cloudKitSyncEnabled != enabled { settings.cloudKitSyncEnabled = enabled }
            if let pending { inbox.receive(pending) }
            if let timestamp, timestamp > lastCompanionSyncTimestamp, transportSelector.isCloudKitEnabled {
                let outcome = try await sync.request(.push)
                if !outcome.skippedBecauseDisabled {
                    lastCompanionSyncTimestamp = max(lastCompanionSyncTimestamp, timestamp)
                }
            }
        case .registerDevice(let device):
            guard identity.deviceClass == .iPhone, device.deviceID != identity.id,
                  let transport = transportSelector.activeTransport() else { return }
            try await trustedDirectory.publishSelfIfNeeded(device, via: transport)
        case let .approvalResponse(id, data, needsRelay):
            if identity.deviceClass == .watch, !needsRelay {
                inbox.acknowledgeCompanionResponse(requestID: id, data: data)
            } else if identity.deviceClass == .iPhone, needsRelay, let transport = transportSelector.activeTransport() {
                try await relayCompanionResponse(data, id: id, via: transport)
            }
        case .requestSync:
            guard identity.deviceClass == .iPhone else { return }
            try await inbox.refresh()
            sendCompanionSnapshot()
        }
    }

    @ObservationIgnored private var lastCompanionSyncTimestamp: TimeInterval = 0

    private func sendCompanionSnapshot() {
        guard let companion else { return }
        let envelopes = inbox.items.compactMap { try? ApprovalRelayCodec.encode($0.envelope) }
        _ = companion.send(.syncState(
            pendingEnvelopes: envelopes, cloudKitEnabled: settings.cloudKitSyncEnabled,
            vaultSyncTimestamp: sync.lastCompletedAt?.timeIntervalSince1970
        ))
    }

    private func relayCompanionResponse(
        _ data: Data, id: UUID, via transport: any CloudKitApprovalRelayTransport
    ) async throws {
        if !inbox.items.contains(where: { $0.id == id }) { try await inbox.refresh() }
        guard let item = inbox.items.first(where: { $0.id == id }) else { return }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let response = try decoder.decode(SignedRemoteApprovalResponse.self, from: data)
        guard response.deviceClass == .watch else { return }
        let devices = try await trustedDirectory.discoverRemoteDevices(excluding: identity.id, via: transport)
        guard let device = devices.first(where: { $0.deviceID == response.deviceID }) else { return }
        _ = try RemoteApprovalVerifier.verify(
            response: response, expectedRequest: item.envelope.request,
            expectedChallengeNonce: item.envelope.challengeNonce, pairedDevice: device, requireCanonicalDigest: true
        )
        try Task.checkCancellation()
        guard transportSelector.isCloudKitEnabled else { return }
        _ = try await inbox.commit(data, requestID: id, via: transport)
        inbox.settle(item.envelope)
        _ = companion?.send(.approvalResponse(requestID: id, responseData: data, needsRelay: false))
        sendCompanionSnapshot()
    }
}

@MainActor @Observable
private final class SettingsState {
    var value: DeviceSettings

    init(_ value: DeviceSettings) {
        self.value = value
    }
}

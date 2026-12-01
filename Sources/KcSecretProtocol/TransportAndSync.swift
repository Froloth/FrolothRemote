import Foundation
import KcSecretCrypto
import KcSecretDomain

/// Owner-approved security defaults for v2 remote authentication and session caching.
public struct RemoteSecuritySettings: Codable, Equatable, Sendable {
    /// Default OFF per finalized v2 security policy (Passkey / iPhone Device Key first; opt-in toggle in UI).
    public var allowRemoteSystemPasswordFallback: Bool
    /// Allows remote iPhone Face ID / Passkey unlock for local Mac requests.
    public var allowRemoteIOSUnlock: Bool
    /// Session cache window (seconds) for `.standard` keys. `.strict` and `--once` keys never use cache.
    public var standardSessionCacheTTL: TimeInterval

    public init(
        allowRemoteSystemPasswordFallback: Bool = false,
        allowRemoteIOSUnlock: Bool = true,
        standardSessionCacheTTL: TimeInterval = SessionApprovalCache.defaultTTL
    ) {
        self.allowRemoteSystemPasswordFallback = allowRemoteSystemPasswordFallback
        self.allowRemoteIOSUnlock = allowRemoteIOSUnlock
        self.standardSessionCacheTTL = standardSessionCacheTTL
    }
}

/// Transport mode for Mac <-> iPhone / remote browser connectivity.
/// OSS default uses direct LAN / Tailscale / Named Tunnel; CloudKit push is an optional hybrid extension.
public enum TransportKind: String, Codable, Equatable, Sendable {
    case localBonjour = "local_bonjour"
    case tailscaleServe = "tailscale_serve"
    case cloudflareNamedTunnel = "cloudflare_named_tunnel"
    case cloudKitRelay = "cloudkit_relay"
}

public struct TransportEndpoint: Codable, Equatable, Sendable {
    public let kind: TransportKind
    public let url: String
    public let supportsPasskey: Bool
    public let supportsPushNotifications: Bool

    public init(
        kind: TransportKind,
        url: String,
        supportsPasskey: Bool,
        supportsPushNotifications: Bool
    ) {
        self.kind = kind
        self.url = url
        self.supportsPasskey = supportsPasskey
        self.supportsPushNotifications = supportsPushNotifications
    }
}

/// Pluggable transport abstraction (Phase 2~4: LAN Bonjour, Tailscale Serve, Cloudflare Tunnel, optional CloudKit).
public protocol TransportProvider: Sendable {
    var kind: TransportKind { get }
    var isConfigured: Bool { get }
    func resolveEndpoint() throws -> TransportEndpoint
}

/// Encrypted vault record wrapper exchanged by `SyncProvider` implementations (e.g. CloudKit Private DB).
/// Cloud storage only ever receives ciphertext envelopes; plaintext never leaves user devices.
public struct SyncRecordEnvelope: Codable, Equatable, Sendable {
    public let recordID: UUID
    public let version: Int
    public let updatedAt: Date
    public let isDeleted: Bool
    public let encryptedMetadata: EncryptedEnvelope?
    public let encryptedPayload: EncryptedEnvelope?

    public init(
        recordID: UUID,
        version: Int,
        updatedAt: Date,
        isDeleted: Bool = false,
        encryptedMetadata: EncryptedEnvelope? = nil,
        encryptedPayload: EncryptedEnvelope? = nil
    ) {
        self.recordID = recordID
        self.version = version
        self.updatedAt = updatedAt
        self.isDeleted = isDeleted
        self.encryptedMetadata = encryptedMetadata
        self.encryptedPayload = encryptedPayload
    }
}

public struct SyncStatus: Codable, Equatable, Sendable {
    public let providerName: String
    public let isEnabled: Bool
    public let lastSyncedAt: Date?
    public let pendingOutboundCount: Int

    public init(
        providerName: String,
        isEnabled: Bool,
        lastSyncedAt: Date? = nil,
        pendingOutboundCount: Int = 0
    ) {
        self.providerName = providerName
        self.isEnabled = isEnabled
        self.lastSyncedAt = lastSyncedAt
        self.pendingOutboundCount = pendingOutboundCount
    }
}

/// Pluggable E2EE vault sync provider (optional CloudKit Private DB in Phase 4; no-op by default in OSS builds).
public protocol SyncProvider: Sendable {
    var providerName: String { get }
    var isEnabled: Bool { get }
    func status() -> SyncStatus
    func push(envelopes: [SyncRecordEnvelope]) throws
    func pull(since: Date?) throws -> [SyncRecordEnvelope]
}

/// Default no-op sync provider used when running in local/tunnel-only OSS mode.
public struct DisabledSyncProvider: SyncProvider {
    public init() {}
    public var providerName: String { "disabled" }
    public var isEnabled: Bool { false }

    public func status() -> SyncStatus {
        SyncStatus(providerName: providerName, isEnabled: false, lastSyncedAt: nil, pendingOutboundCount: 0)
    }

    public func push(envelopes: [SyncRecordEnvelope]) throws {}
    public func pull(since: Date?) throws -> [SyncRecordEnvelope] { [] }
}

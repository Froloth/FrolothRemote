import Foundation
import KcSecretDomain

/// JSON-RPC message types for Phase 2 CLI <-> KCSecretMac Unix Domain Socket IPC bridge.
public enum IPCMethod: String, Codable, Equatable, Sendable {
    case ping
    case status
    case listKeys = "list_keys"
    case keyStatus = "key_status"
    case leaseSecrets = "lease_secrets"
    case requestSecretEntry = "request_secret_entry"
}

public struct IPCLeaseRequest: Codable, Equatable, Sendable {
    public let keys: [String]
    public let action: String?
    public let domain: String?
    public let reason: String?
    public let commandSummary: String
    public let workingDirectory: String?
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool

    public init(
        keys: [String],
        action: String? = nil,
        domain: String? = nil,
        reason: String? = nil,
        commandSummary: String,
        workingDirectory: String? = nil,
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false
    ) {
        self.keys = keys
        self.action = action
        self.domain = domain
        self.reason = reason
        self.commandSummary = commandSummary
        self.workingDirectory = workingDirectory
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
    }
}

public struct IPCKeyStatusRequest: Codable, Equatable, Sendable {
    public let keyName: String

    public init(keyName: String) {
        self.keyName = keyName
    }
}

public struct IPCSecretEntryRequest: Codable, Equatable, Sendable {
    public let keyName: String
    public let reason: String?
    public let ttlSeconds: Int?
    public let oneTime: Bool
    public let domain: String?
    public let username: String?

    public init(
        keyName: String,
        reason: String? = nil,
        ttlSeconds: Int? = nil,
        oneTime: Bool = false,
        domain: String? = nil,
        username: String? = nil
    ) {
        self.keyName = keyName
        self.reason = reason
        self.ttlSeconds = ttlSeconds
        self.oneTime = oneTime
        self.domain = domain
        self.username = username
    }
}

public struct IPCDaemonStatus: Codable, Equatable, Sendable {
    public let version: String
    public let vaultRecordCount: Int
    public let isUnlocked: Bool
    public let remoteUnlockAvailable: Bool
    public let remoteSystemPasswordFallbackEnabled: Bool
    public let swiftailState: String
    public let swiftailFQDN: String?

    public init(
        version: String = "2.0.0-phase2",
        vaultRecordCount: Int,
        isUnlocked: Bool = true,
        remoteUnlockAvailable: Bool,
        remoteSystemPasswordFallbackEnabled: Bool,
        swiftailState: String = "stopped",
        swiftailFQDN: String? = nil
    ) {
        self.version = version
        self.vaultRecordCount = vaultRecordCount
        self.isUnlocked = isUnlocked
        self.remoteUnlockAvailable = remoteUnlockAvailable
        self.remoteSystemPasswordFallbackEnabled = remoteSystemPasswordFallbackEnabled
        self.swiftailState = swiftailState
        self.swiftailFQDN = swiftailFQDN
    }
}

public struct IPCKeyMetadataItem: Codable, Equatable, Sendable {
    public let name: String
    public let domain: String?
    public let username: String?
    public let maskedPreview: String?
    public let byteCount: Int?
    public let modifiedAt: Date?
    public let policy: SecretPolicy
    public let tags: [String]

    public init(
        name: String,
        domain: String? = nil,
        username: String? = nil,
        maskedPreview: String? = nil,
        byteCount: Int? = nil,
        modifiedAt: Date? = nil,
        policy: SecretPolicy = .persistent,
        tags: [String] = []
    ) {
        self.name = name
        self.domain = domain
        self.username = username
        self.maskedPreview = maskedPreview
        self.byteCount = byteCount
        self.modifiedAt = modifiedAt
        self.policy = policy
        self.tags = tags
    }

    public init(from metadata: SecretMetadata) {
        self.name = metadata.name
        self.domain = metadata.domain
        self.username = metadata.username
        self.maskedPreview = metadata.maskedPreview
        self.byteCount = metadata.byteCount
        self.modifiedAt = metadata.modifiedAt
        self.policy = metadata.policy
        self.tags = metadata.tags
    }

    public func toSecretMetadata() -> SecretMetadata {
        SecretMetadata(
            name: name,
            byteCount: byteCount,
            modifiedAt: modifiedAt,
            policy: policy,
            domain: domain,
            username: username,
            tags: tags,
            maskedPreview: maskedPreview
        )
    }
}

public struct IPCLeaseResult: Codable, Equatable, Sendable {
    /// Ephemeral secret values leased strictly in-memory over the local 0600 same-UID socket.
    public let secrets: [String: String]
    public let approvedBy: ApprovalAuthMethod
    public let deviceName: String?

    public init(
        secrets: [String: String],
        approvedBy: ApprovalAuthMethod,
        deviceName: String? = nil
    ) {
        self.secrets = secrets
        self.approvedBy = approvedBy
        self.deviceName = deviceName
    }
}

public struct IPCSecretEntryResult: Codable, Equatable, Sendable {
    public let keyName: String
    public let maskedPreview: String
    public let byteCount: Int
    public let policy: SecretPolicy

    public init(
        keyName: String,
        maskedPreview: String,
        byteCount: Int,
        policy: SecretPolicy
    ) {
        self.keyName = keyName
        self.maskedPreview = maskedPreview
        self.byteCount = byteCount
        self.policy = policy
    }
}

/// Wire request envelope sent from `kc-secret` CLI to `KCSecretMac` over the local Unix Domain Socket.
public struct IPCRequestEnvelope: Codable, Equatable, Sendable {
    public let id: UUID
    public let method: IPCMethod
    public let lease: IPCLeaseRequest?
    public let keyStatus: IPCKeyStatusRequest?
    public let secretEntry: IPCSecretEntryRequest?

    public init(
        id: UUID = UUID(),
        method: IPCMethod,
        lease: IPCLeaseRequest? = nil,
        keyStatus: IPCKeyStatusRequest? = nil,
        secretEntry: IPCSecretEntryRequest? = nil
    ) {
        self.id = id
        self.method = method
        self.lease = lease
        self.keyStatus = keyStatus
        self.secretEntry = secretEntry
    }
}

/// Wire response envelope returned by `KCSecretMac` to `kc-secret` CLI.
public struct IPCResponseEnvelope: Codable, Equatable, Sendable {
    public let id: UUID
    public let ok: Bool
    public let exitCode: AgentExitCode
    public let error: AgentErrorPayload?
    public let daemonStatus: IPCDaemonStatus?
    public let keys: [IPCKeyMetadataItem]?
    public let keyMetadata: IPCKeyMetadataItem?
    public let leaseResult: IPCLeaseResult?
    public let entryResult: IPCSecretEntryResult?
    public let events: [ApprovalEventPayload]

    public init(
        id: UUID,
        ok: Bool,
        exitCode: AgentExitCode = .ok,
        error: AgentErrorPayload? = nil,
        daemonStatus: IPCDaemonStatus? = nil,
        keys: [IPCKeyMetadataItem]? = nil,
        keyMetadata: IPCKeyMetadataItem? = nil,
        leaseResult: IPCLeaseResult? = nil,
        entryResult: IPCSecretEntryResult? = nil,
        events: [ApprovalEventPayload] = []
    ) {
        self.id = id
        self.ok = ok
        self.exitCode = exitCode
        self.error = error
        self.daemonStatus = daemonStatus
        self.keys = keys
        self.keyMetadata = keyMetadata
        self.leaseResult = leaseResult
        self.entryResult = entryResult
        self.events = events
    }

    public static func failure(
        id: UUID,
        exitCode: AgentExitCode,
        errorCode: AgentErrorCode,
        message: String,
        keys: [String] = [],
        nextAction: String,
        events: [ApprovalEventPayload] = []
    ) -> IPCResponseEnvelope {
        IPCResponseEnvelope(
            id: id,
            ok: false,
            exitCode: exitCode,
            error: AgentErrorPayload(
                error: errorCode,
                message: message,
                keys: keys,
                nextAction: nextAction
            ),
            events: events
        )
    }
}

/// Verified local peer identity extracted via `getpeereid` and `LOCAL_PEERPID`.
public struct IPCPeerContext: Equatable, Sendable {
    public let uid: UInt32
    public let pid: Int32
    public let processName: String

    public init(uid: UInt32, pid: Int32, processName: String) {
        self.uid = uid
        self.pid = pid
        self.processName = processName
    }
}

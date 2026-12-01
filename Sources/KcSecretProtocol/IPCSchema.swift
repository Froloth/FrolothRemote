import Foundation
import KcSecretDomain

/// JSON-RPC message types for Phase 2 CLI <-> KCSecretMac Unix Domain Socket IPC bridge.
public enum IPCMethod: String, Codable, Equatable, Sendable {
    case ping
    case status
    case listKeys = "list_keys"
    case leaseSecrets = "lease_secrets"
    case requestSecretEntry = "request_secret_entry"
}

public struct IPCLeaseRequest: Codable, Equatable, Sendable {
    public let keys: [String]
    public let commandSummary: String
    public let workingDirectory: String?
    public let allowRemoteUnlock: Bool

    public init(
        keys: [String],
        commandSummary: String,
        workingDirectory: String? = nil,
        allowRemoteUnlock: Bool = true
    ) {
        self.keys = keys
        self.commandSummary = commandSummary
        self.workingDirectory = workingDirectory
        self.allowRemoteUnlock = allowRemoteUnlock
    }
}

public struct IPCDaemonStatus: Codable, Equatable, Sendable {
    public let version: String
    public let vaultRecordCount: Int
    public let remoteUnlockAvailable: Bool
    public let remoteSystemPasswordFallbackEnabled: Bool

    public init(
        version: String,
        vaultRecordCount: Int,
        remoteUnlockAvailable: Bool,
        remoteSystemPasswordFallbackEnabled: Bool
    ) {
        self.version = version
        self.vaultRecordCount = vaultRecordCount
        self.remoteUnlockAvailable = remoteUnlockAvailable
        self.remoteSystemPasswordFallbackEnabled = remoteSystemPasswordFallbackEnabled
    }
}

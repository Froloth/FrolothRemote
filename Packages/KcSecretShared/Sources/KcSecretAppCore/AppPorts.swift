import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol

public struct DeviceIdentity: Sendable {
    public let id: UUID
    public let name: String
    public let deviceClass: AppleDeviceClass
    public let signer: any DeviceKeyProvider
    public let remoteEndpointProvider: (@Sendable () -> RemoteEndpointMetadata?)?

    public init(
        id: UUID,
        name: String,
        deviceClass: AppleDeviceClass,
        signer: any DeviceKeyProvider,
        remoteEndpointProvider: (@Sendable () -> RemoteEndpointMetadata?)? = nil
    ) {
        self.id = id
        self.name = name
        self.deviceClass = deviceClass
        self.signer = signer
        self.remoteEndpointProvider = remoteEndpointProvider
    }

    public func descriptor() throws -> DeviceKeyDescriptor {
        try DeviceKeyDescriptor(
            deviceID: id,
            deviceName: name,
            publicKeyX963: signer.publicKeyX963(),
            remoteEndpoint: remoteEndpointProvider?()
        )
    }
}

public protocol UserPresenceAuthenticator: Sendable {
    func authenticate(reason: String) async throws -> ApprovalAuthMethod
}

public protocol SecretClipboard: Sendable {
    func copy(_ secret: String, clearAfterSeconds: Int)
    func clear()
}

public struct DeviceSettings: Codable, Equatable, Sendable {
    public var cloudKitSyncEnabled: Bool
    public var allowRemoteIOSUnlock: Bool
    public var allowWatchHighRiskApprovals: Bool
    public var allowRemoteSystemPasswordFallback: Bool
    public var standardSessionCacheSeconds: Int
    /// Default OFF. See `RemoteSecuritySettings.allowDesignStudioPairingApprovals`.
    public var allowDesignStudioPairingApprovals: Bool
    public var designStudioApproverPin: DesignStudioApproverPin?

    public init(
        cloudKitSyncEnabled: Bool = true,
        allowRemoteIOSUnlock: Bool = true,
        allowWatchHighRiskApprovals: Bool = false,
        allowRemoteSystemPasswordFallback: Bool = false,
        standardSessionCacheSeconds: Int = 300,
        allowDesignStudioPairingApprovals: Bool = false,
        designStudioApproverPin: DesignStudioApproverPin? = nil
    ) {
        self.allowDesignStudioPairingApprovals = allowDesignStudioPairingApprovals
        self.designStudioApproverPin = designStudioApproverPin
        self.cloudKitSyncEnabled = cloudKitSyncEnabled
        self.allowRemoteIOSUnlock = allowRemoteIOSUnlock
        self.allowWatchHighRiskApprovals = allowWatchHighRiskApprovals
        self.allowRemoteSystemPasswordFallback = allowRemoteSystemPasswordFallback
        self.standardSessionCacheSeconds = standardSessionCacheSeconds
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            cloudKitSyncEnabled: try container.decodeIfPresent(Bool.self, forKey: .cloudKitSyncEnabled) ?? true,
            allowRemoteIOSUnlock: try container.decodeIfPresent(Bool.self, forKey: .allowRemoteIOSUnlock) ?? true,
            allowWatchHighRiskApprovals: try container.decodeIfPresent(Bool.self, forKey: .allowWatchHighRiskApprovals) ?? false,
            allowRemoteSystemPasswordFallback: try container.decodeIfPresent(Bool.self, forKey: .allowRemoteSystemPasswordFallback) ?? false,
            standardSessionCacheSeconds: try container.decodeIfPresent(Int.self, forKey: .standardSessionCacheSeconds) ?? 300,
            allowDesignStudioPairingApprovals: (try? container.decodeIfPresent(Bool.self, forKey: .allowDesignStudioPairingApprovals)) ?? false,
            designStudioApproverPin: try container.decodeIfPresent(DesignStudioApproverPin.self, forKey: .designStudioApproverPin)
        )
    }
}

public protocol DeviceSettingsStore: Sendable {
    func load() -> DeviceSettings
    func save(_ settings: DeviceSettings)
}

public protocol CompanionLink: Sendable {
    func send(_ message: CompanionMessage) -> Bool
    var incoming: AsyncStream<CompanionMessage> { get }
}

public struct ReauthPolicy: Equatable, Sendable {
    public static let unifiedStandardDirect = Self()

    private init() {}

    public func requiresReauthentication(for record: SecretRecordMetadata, isUnlocked: Bool) -> Bool {
        !isUnlocked || record.policy.effectiveAuthLevel != .standard
    }
}

enum AppPresence {
    static func authenticate(using authenticator: any UserPresenceAuthenticator, reason: String) async throws {
        let method = try await authenticator.authenticate(reason: reason)
        guard method != .cachedSession else { throw VaultSessionError.freshAuthenticationRequired }
        try Task.checkCancellation()
    }
}

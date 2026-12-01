import Foundation

/// Foundation descriptors for Phase 3 (WebAuthn Passkey) and Phase 4 (iPhone Secure Enclave Device Key).
public struct PasskeyCredentialDescriptor: Codable, Equatable, Sendable {
    public let credentialID: Data
    public let rpID: String
    public let publicKeyCOSE: Data
    public let signCount: UInt32
    public let label: String
    public let createdAt: Date

    public init(
        credentialID: Data,
        rpID: String,
        publicKeyCOSE: Data,
        signCount: UInt32 = 0,
        label: String,
        createdAt: Date = Date()
    ) {
        self.credentialID = credentialID
        self.rpID = rpID
        self.publicKeyCOSE = publicKeyCOSE
        self.signCount = signCount
        self.label = label
        self.createdAt = createdAt
    }
}

/// Descriptor for a paired iPhone/Apple device holding a Secure Enclave P-256 signing key.
public struct DeviceKeyDescriptor: Codable, Equatable, Sendable {
    public let deviceID: UUID
    public let deviceName: String
    public let publicKeyX963: Data
    public let pairedAt: Date

    public init(
        deviceID: UUID = UUID(),
        deviceName: String,
        publicKeyX963: Data,
        pairedAt: Date = Date()
    ) {
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.publicKeyX963 = publicKeyX963
        self.pairedAt = pairedAt
    }
}

/// Single-use cryptographic challenge bound to a remote approval or handoff session.
public struct RemoteAuthChallenge: Codable, Equatable, Sendable {
    public let nonce: Data
    public let contextHash: Data
    public let issuedAt: Date
    public let expiresAt: Date

    public init(
        nonce: Data,
        contextHash: Data,
        issuedAt: Date,
        expiresAt: Date
    ) {
        self.nonce = nonce
        self.contextHash = contextHash
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
    }

    public func isExpired(asOf now: Date) -> Bool {
        now >= expiresAt
    }
}

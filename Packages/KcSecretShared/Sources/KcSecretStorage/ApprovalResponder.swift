import Foundation
import KcSecretCrypto
import KcSecretProtocol
#if canImport(CloudKit)
import CloudKit
#endif

public enum ResponderCommit: Equatable, Sendable {
    case committed
    case alreadyAnswered
}

public struct ApprovalResponder: Sendable {
    private let vault: EncryptedVaultStore
    private let signer: any DeviceKeyProvider
    private let deviceID: UUID
    private let deviceClass: AppleDeviceClass

    public init(vault: EncryptedVaultStore, signer: any DeviceKeyProvider, deviceID: UUID, deviceClass: AppleDeviceClass) {
        self.vault = vault
        self.signer = signer
        self.deviceID = deviceID
        self.deviceClass = deviceClass
    }

    public static func sealRequestedDEKs(
        from vault: EncryptedVaultStore,
        for request: ApprovalRequest,
        action: RemoteApprovalAction,
        requestDigest: Data,
        responderDeviceID: UUID
    ) throws -> [HPKEDEKBox]? {
        guard (action == .approve || action == .approveForSession), !request.wrappedDEKs.isEmpty else {
            return nil
        }
        guard let recipientKey = request.macEphemeralPublicKey else {
            throw EnvelopeCryptoError.invalidPublicKey
        }
        return try request.wrappedDEKs.map { descriptor in
            var dek = try vault.unwrapRequestedDEK(descriptor)
            defer { MemoryZeroizer.zeroize(&dek) }
            return try HPKEDEKCrypto.sealDEK(
                dekData: dek,
                recordID: descriptor.recordID,
                masterKeyID: descriptor.masterKeyID,
                macEphemeralPublicKey: recipientKey,
                requestDigest: requestDigest,
                responderDeviceID: responderDeviceID
            )
        }
    }

    public func makeResponse(
        for envelope: ApprovalRelayEnvelope,
        action: RemoteApprovalAction,
        encryptedSecret: E2EESealedBox? = nil,
        now: Date = Date()
    ) throws -> Data {
        let request = envelope.request
        let digest = CanonicalRequestDigest.compute(for: request, challengeNonce: envelope.challengeNonce)
        let boxes = try Self.sealRequestedDEKs(
            from: vault,
            for: request,
            action: action,
            requestDigest: digest,
            responderDeviceID: deviceID
        )
        let response = try SignedRemoteApprovalResponse.createSigned(
            requestID: request.id,
            deviceID: deviceID,
            deviceClass: deviceClass,
            requestDigest: digest,
            action: action,
            challengeNonce: envelope.challengeNonce,
            encryptedSecret: encryptedSecret,
            unwrappedDEKs: boxes,
            using: signer,
            issuedAt: now
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(response)
    }

    public func commit(
        _ responseData: Data,
        requestID: UUID,
        via transport: any CloudKitApprovalRelayTransport
    ) throws -> ResponderCommit {
        try Self.commitSignedResponse(responseData, requestID: requestID, via: transport)
    }

    /// Device-key and passkey responses compete for the same first-writer slot.
    public static func commitSignedResponse(
        _ responseData: Data,
        requestID: UUID,
        via transport: any CloudKitApprovalRelayTransport
    ) throws -> ResponderCommit {
        do {
            _ = try transport.commitApprovalResponseCAS(
                requestID: requestID, responseData: responseData, expectedChangeTag: nil
            )
            return .committed
        } catch CloudKitTransportError.serverRecordChanged {
            return .alreadyAnswered
        } catch {
            #if canImport(CloudKit)
            if let cloudError = error as? CKError, cloudError.code == .serverRecordChanged {
                return .alreadyAnswered
            }
            #endif
            throw error
        }
    }
}

import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain

/// Action selected by the owner on a paired iPhone in response to a remote approval request.
public enum RemoteApprovalAction: String, Codable, Equatable, Sendable {
    case approve
    case approveForSession = "approve_for_session"
    case deny
    case submitSecret = "submit_secret"
}

/// Cryptographically signed response produced by a paired iPhone's Secure Enclave P-256 device key.
public struct SignedRemoteApprovalResponse: Codable, Equatable, Sendable {
    public let requestID: UUID
    public let deviceID: UUID
    public let action: RemoteApprovalAction
    public let challengeNonce: Data
    public let encryptedSecret: E2EESealedBox?
    public let issuedAt: Date
    public let signatureDER: Data

    public init(
        requestID: UUID,
        deviceID: UUID,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox? = nil,
        issuedAt: Date = Date(),
        signatureDER: Data
    ) {
        self.requestID = requestID
        self.deviceID = deviceID
        self.action = action
        self.challengeNonce = challengeNonce
        self.encryptedSecret = encryptedSecret
        self.issuedAt = issuedAt
        self.signatureDER = signatureDER
    }

    /// Canonical signing transcript binding requestID, deviceID, action, challengeNonce, and optional ciphertext hash.
    public static func canonicalTranscript(
        requestID: UUID,
        deviceID: UUID,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox?
    ) -> Data {
        var data = Data("kc-secret-remote-approval-v2|".utf8)
        data.append(Data(requestID.uuidString.utf8))
        data.append(Data("|".utf8))
        data.append(Data(deviceID.uuidString.utf8))
        data.append(Data("|".utf8))
        data.append(Data(action.rawValue.utf8))
        data.append(Data("|".utf8))
        data.append(challengeNonce)
        if let box = encryptedSecret {
            data.append(Data("|".utf8))
            data.append(Data(SHA256.hash(data: box.ciphertext)))
        }
        return data
    }

    public static func createSigned(
        requestID: UUID,
        deviceID: UUID,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox? = nil,
        using keyProvider: any DeviceSigningKeyProvider,
        issuedAt: Date = Date()
    ) throws -> SignedRemoteApprovalResponse {
        let transcript = canonicalTranscript(
            requestID: requestID,
            deviceID: deviceID,
            action: action,
            challengeNonce: challengeNonce,
            encryptedSecret: encryptedSecret
        )
        let signature = try keyProvider.sign(transcript)
        return SignedRemoteApprovalResponse(
            requestID: requestID,
            deviceID: deviceID,
            action: action,
            challengeNonce: challengeNonce,
            encryptedSecret: encryptedSecret,
            issuedAt: issuedAt,
            signatureDER: signature
        )
    }
}

public enum RemoteApprovalVerificationError: Error, Equatable, CustomStringConvertible {
    case unknownDevice(UUID)
    case requestIDMismatch
    case challengeMismatch
    case invalidSignature
    case expired

    public var description: String {
        switch self {
        case let .unknownDevice(id):
            return "Remote approval came from an unpaired device (\(id.uuidString))."
        case .requestIDMismatch:
            return "Remote approval request ID does not match active session."
        case .challengeMismatch:
            return "Remote approval challenge nonce mismatch."
        case .invalidSignature:
            return "Remote approval P-256 device signature verification failed."
        case .expired:
            return "Remote approval request expired."
        }
    }
}

/// Verifies signed iPhone device-key approval responses against paired `DeviceKeyDescriptor` records.
public enum RemoteApprovalVerifier {
    public static func verify(
        response: SignedRemoteApprovalResponse,
        expectedRequest: ApprovalRequest,
        expectedChallengeNonce: Data,
        pairedDevice: DeviceKeyDescriptor,
        now: Date = Date()
    ) throws -> ApprovalDecision {
        guard now < expectedRequest.expiresAt else {
            throw RemoteApprovalVerificationError.expired
        }
        guard response.requestID == expectedRequest.id else {
            throw RemoteApprovalVerificationError.requestIDMismatch
        }
        guard response.deviceID == pairedDevice.deviceID else {
            throw RemoteApprovalVerificationError.unknownDevice(response.deviceID)
        }
        guard TOTPAuth.constantTimeEqual(response.challengeNonce, expectedChallengeNonce) else {
            throw RemoteApprovalVerificationError.challengeMismatch
        }

        let transcript = SignedRemoteApprovalResponse.canonicalTranscript(
            requestID: response.requestID,
            deviceID: response.deviceID,
            action: response.action,
            challengeNonce: response.challengeNonce,
            encryptedSecret: response.encryptedSecret
        )
        guard SoftwareDeviceKeyProvider.verify(
            signatureDER: response.signatureDER,
            for: transcript,
            publicKeyX963: pairedDevice.publicKeyX963
        ) else {
            throw RemoteApprovalVerificationError.invalidSignature
        }

        switch response.action {
        case .deny:
            return .denied(reason: "Denied on \(pairedDevice.deviceName).")
        case .approve:
            return .approved(
                method: .remoteIOSDeviceKey,
                cacheEligible: false,
                grantedAt: now,
                deviceName: pairedDevice.deviceName
            )
        case .approveForSession:
            return .approved(
                method: .remoteIOSDeviceKey,
                cacheEligible: expectedRequest.requiredAuthLevel == .standard,
                grantedAt: now,
                deviceName: pairedDevice.deviceName
            )
        case .submitSecret:
            return .approved(
                method: .remoteIOSDeviceKey,
                cacheEligible: false,
                grantedAt: now,
                deviceName: pairedDevice.deviceName
            )
        }
    }
}

/// `RemoteApprovalChannel` implementation backed by paired iPhone P-256 device keys and a pluggable transport round-trip.
public final class PairedDeviceRemoteApprovalChannel: RemoteApprovalChannel, @unchecked Sendable {
    public typealias RoundTrip = @Sendable (ApprovalRequest, Data) throws -> SignedRemoteApprovalResponse?

    public let channelName: String
    private let pairedDevicesProvider: @Sendable () -> [DeviceKeyDescriptor]
    private let roundTrip: RoundTrip
    private let now: @Sendable () -> Date

    public init(
        channelName: String = "iPhone Face ID (Swiftail Device Key)",
        pairedDevices: @escaping @Sendable () -> [DeviceKeyDescriptor],
        roundTrip: @escaping RoundTrip,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.channelName = channelName
        self.pairedDevicesProvider = pairedDevices
        self.roundTrip = roundTrip
        self.now = now
    }

    public var isAvailable: Bool {
        !pairedDevicesProvider().isEmpty
    }

    public func requestApproval(_ request: ApprovalRequest) throws -> ApprovalDecision {
        let devices = pairedDevicesProvider()
        guard !devices.isEmpty else {
            return .unavailable("No paired iPhone device found.")
        }
        let nonce = try TOTPAuth.randomBytes(count: 32)
        guard let response = try roundTrip(request, nonce) else {
            return .timedOut
        }
        guard let device = devices.first(where: { $0.deviceID == response.deviceID }) else {
            return .denied(reason: RemoteApprovalVerificationError.unknownDevice(response.deviceID).description)
        }
        do {
            return try RemoteApprovalVerifier.verify(
                response: response,
                expectedRequest: request,
                expectedChallengeNonce: nonce,
                pairedDevice: device,
                now: now()
            )
        } catch {
            return .denied(reason: String(describing: error))
        }
    }
}

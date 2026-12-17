import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain

/// Action selected by the owner on a paired Apple device in response to a remote approval request.
public enum RemoteApprovalAction: String, Codable, Equatable, Sendable {
    case approve
    case approveForSession = "approve_for_session"
    case deny
    case submitSecret = "submit_secret"
}

/// WebAuthn / FIDO2 assertion proof attached to a `.webPasskey` remote approval response.
/// The WebAuthn challenge is `Base64URL(SHA256(SignedRemoteApprovalResponse.canonicalTranscript(...)))`,
/// binding the hardware passkey / security key signature to the full WYSIWYS approval payload.
public struct WebAuthnApprovalAssertion: Codable, Equatable, Sendable {
    public let credentialID: Data
    public let rpID: String
    public let authenticatorData: Data
    public let clientDataJSON: Data
    public let signatureDER: Data

    public init(
        credentialID: Data,
        rpID: String,
        authenticatorData: Data,
        clientDataJSON: Data,
        signatureDER: Data
    ) {
        self.credentialID = credentialID
        self.rpID = rpID
        self.authenticatorData = authenticatorData
        self.clientDataJSON = clientDataJSON
        self.signatureDER = signatureDER
    }
}

/// Cryptographically signed response produced by a paired Apple device's P-256 hardware key
/// or a registered FIDO2 / WebAuthn passkey.
public struct SignedRemoteApprovalResponse: Codable, Equatable, Sendable {
    public let requestID: UUID
    public let deviceID: UUID
    public let deviceClass: AppleDeviceClass
    public let requestDigest: Data?
    public let action: RemoteApprovalAction
    public let challengeNonce: Data
    public let encryptedSecret: E2EESealedBox?
    public let unwrappedDEKs: [HPKEDEKBox]?
    public let issuedAt: Date
    public let signatureDER: Data
    public let webAuthnAssertion: WebAuthnApprovalAssertion?

    enum CodingKeys: String, CodingKey {
        case requestID
        case deviceID
        case deviceClass
        case requestDigest
        case action
        case challengeNonce
        case encryptedSecret
        case unwrappedDEKs
        case issuedAt
        case signatureDER
        case webAuthnAssertion
    }

    public init(
        requestID: UUID,
        deviceID: UUID,
        deviceClass: AppleDeviceClass = .iPhone,
        requestDigest: Data? = nil,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox? = nil,
        unwrappedDEKs: [HPKEDEKBox]? = nil,
        issuedAt: Date = Date(),
        signatureDER: Data,
        webAuthnAssertion: WebAuthnApprovalAssertion? = nil
    ) {
        self.requestID = requestID
        self.deviceID = deviceID
        self.deviceClass = deviceClass
        self.requestDigest = requestDigest
        self.action = action
        self.challengeNonce = challengeNonce
        self.encryptedSecret = encryptedSecret
        self.unwrappedDEKs = unwrappedDEKs
        self.issuedAt = issuedAt
        self.signatureDER = signatureDER
        self.webAuthnAssertion = webAuthnAssertion
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.requestID = try c.decode(UUID.self, forKey: .requestID)
        self.deviceID = try c.decode(UUID.self, forKey: .deviceID)
        self.deviceClass = try c.decodeIfPresent(AppleDeviceClass.self, forKey: .deviceClass) ?? .iPhone
        self.requestDigest = try c.decodeIfPresent(Data.self, forKey: .requestDigest)
        self.action = try c.decode(RemoteApprovalAction.self, forKey: .action)
        self.challengeNonce = try c.decode(Data.self, forKey: .challengeNonce)
        self.encryptedSecret = try c.decodeIfPresent(E2EESealedBox.self, forKey: .encryptedSecret)
        self.unwrappedDEKs = try c.decodeIfPresent([HPKEDEKBox].self, forKey: .unwrappedDEKs)
        self.issuedAt = try c.decode(Date.self, forKey: .issuedAt)
        self.signatureDER = try c.decode(Data.self, forKey: .signatureDER)
        self.webAuthnAssertion = try c.decodeIfPresent(WebAuthnApprovalAssertion.self, forKey: .webAuthnAssertion)
    }

    /// Canonical signing transcript binding full WYSIWYS `requestDigest`, device identity, class,
    /// action, challenge nonce, full E2EE box header/ciphertext, and HPKE unwrapped DEK bundles.
    public static func canonicalTranscript(
        requestID: UUID,
        deviceID: UUID,
        deviceClass: AppleDeviceClass = .iPhone,
        requestDigest: Data? = nil,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox?,
        unwrappedDEKs: [HPKEDEKBox]? = nil
    ) -> Data {
        var data = Data("kc-secret-remote-approval-v3|".utf8)
        data.append(Data(requestID.uuidString.utf8))
        data.append(Data("|".utf8))
        data.append(Data(deviceID.uuidString.utf8))
        data.append(Data("|".utf8))
        data.append(Data(deviceClass.rawValue.utf8))
        data.append(Data("|".utf8))
        if let requestDigest {
            data.append(requestDigest)
        }
        data.append(Data("|".utf8))
        data.append(Data(action.rawValue.utf8))
        data.append(Data("|".utf8))
        data.append(challengeNonce)
        if let box = encryptedSecret {
            data.append(Data("|box:".utf8))
            data.append(box.canonicalDigest())
        }
        if let unwrappedDEKs, !unwrappedDEKs.isEmpty {
            data.append(Data("|deks:".utf8))
            for dekBox in unwrappedDEKs.sorted(by: { $0.recordID.uuidString < $1.recordID.uuidString }) {
                data.append(dekBox.canonicalTranscriptBytes())
            }
        }
        return data
    }

    public static func webAuthnChallenge(
        requestID: UUID,
        deviceID: UUID,
        requestDigest: Data?,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox? = nil,
        unwrappedDEKs: [HPKEDEKBox]? = nil
    ) -> Data {
        let transcript = canonicalTranscript(
            requestID: requestID,
            deviceID: deviceID,
            deviceClass: .webPasskey,
            requestDigest: requestDigest,
            action: action,
            challengeNonce: challengeNonce,
            encryptedSecret: encryptedSecret,
            unwrappedDEKs: unwrappedDEKs
        )
        return Data(SHA256.hash(data: transcript))
    }

    public static func createWebAuthnSigned(
        requestID: UUID,
        deviceID: UUID,
        requestDigest: Data? = nil,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox? = nil,
        unwrappedDEKs: [HPKEDEKBox]? = nil,
        assertion: WebAuthnApprovalAssertion,
        issuedAt: Date = Date()
    ) -> SignedRemoteApprovalResponse {
        SignedRemoteApprovalResponse(
            requestID: requestID,
            deviceID: deviceID,
            deviceClass: .webPasskey,
            requestDigest: requestDigest,
            action: action,
            challengeNonce: challengeNonce,
            encryptedSecret: encryptedSecret,
            unwrappedDEKs: unwrappedDEKs,
            issuedAt: issuedAt,
            signatureDER: assertion.signatureDER,
            webAuthnAssertion: assertion
        )
    }

    public static func createSigned(
        requestID: UUID,
        deviceID: UUID,
        deviceClass: AppleDeviceClass = .iPhone,
        requestDigest: Data? = nil,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox? = nil,
        unwrappedDEKs: [HPKEDEKBox]? = nil,
        using keyProvider: any DeviceSigningKeyProvider,
        issuedAt: Date = Date()
    ) throws -> SignedRemoteApprovalResponse {
        let transcript = canonicalTranscript(
            requestID: requestID,
            deviceID: deviceID,
            deviceClass: deviceClass,
            requestDigest: requestDigest,
            action: action,
            challengeNonce: challengeNonce,
            encryptedSecret: encryptedSecret,
            unwrappedDEKs: unwrappedDEKs
        )
        let signature = try keyProvider.sign(transcript)
        return SignedRemoteApprovalResponse(
            requestID: requestID,
            deviceID: deviceID,
            deviceClass: deviceClass,
            requestDigest: requestDigest,
            action: action,
            challengeNonce: challengeNonce,
            encryptedSecret: encryptedSecret,
            unwrappedDEKs: unwrappedDEKs,
            issuedAt: issuedAt,
            signatureDER: signature
        )
    }

    /// Convenience factory computing canonical WYSIWYS `requestDigest` directly from `ApprovalRequest`.
    public static func createWYSIWYSSigned(
        for request: ApprovalRequest,
        deviceID: UUID,
        deviceClass: AppleDeviceClass,
        action: RemoteApprovalAction,
        challengeNonce: Data,
        encryptedSecret: E2EESealedBox? = nil,
        unwrappedDEKs: [HPKEDEKBox]? = nil,
        using keyProvider: any DeviceSigningKeyProvider,
        issuedAt: Date = Date()
    ) throws -> SignedRemoteApprovalResponse {
        let digest = CanonicalRequestDigest.compute(for: request, challengeNonce: challengeNonce)
        return try createSigned(
            requestID: request.id,
            deviceID: deviceID,
            deviceClass: deviceClass,
            requestDigest: digest,
            action: action,
            challengeNonce: challengeNonce,
            encryptedSecret: encryptedSecret,
            unwrappedDEKs: unwrappedDEKs,
            using: keyProvider,
            issuedAt: issuedAt
        )
    }
}

public enum RemoteApprovalVerificationError: Error, Equatable, CustomStringConvertible {
    case unknownDevice(UUID)
    case requestIDMismatch
    case requestDigestMismatch
    case missingCanonicalDigest
    case challengeMismatch
    case invalidSignature
    case expired
    case watchHighRiskDisallowed
    case missingEncryptedSecret
    case invalidActionForRequest

    public var description: String {
        switch self {
        case let .unknownDevice(id):
            return "Remote approval came from an unpaired device (\(id.uuidString))."
        case .requestIDMismatch:
            return "Remote approval request ID does not match active session."
        case .requestDigestMismatch:
            return "Remote approval WYSIWYS request digest mismatch (possible relay tampering)."
        case .missingCanonicalDigest:
            return "Remote approval missing required WYSIWYS request digest."
        case .challengeMismatch:
            return "Remote approval challenge nonce mismatch."
        case .invalidSignature:
            return "Remote approval P-256 device signature verification failed."
        case .expired:
            return "Remote approval request expired."
        case .watchHighRiskDisallowed:
            return "Apple Watch wrist-detection cannot approve .strict, --once, or Sealed Drop requests unless explicitly opted in."
        case .missingEncryptedSecret:
            return "Remote approval is missing the required E2EE encrypted secret payload."
        case .invalidActionForRequest:
            return "Remote approval action is not permitted for this request type."
        }
    }
}

/// Verifies signed Apple device-key approval responses against paired `DeviceKeyDescriptor` records.
public enum RemoteApprovalVerifier {
    public static func verify(
        response: SignedRemoteApprovalResponse,
        expectedRequest: ApprovalRequest,
        expectedChallengeNonce: Data,
        pairedDevice: DeviceKeyDescriptor,
        requireCanonicalDigest: Bool = false,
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

        let expectedDigest = CanonicalRequestDigest.compute(for: expectedRequest, challengeNonce: expectedChallengeNonce)
        if let responseDigest = response.requestDigest {
            guard TOTPAuth.constantTimeEqual(responseDigest, expectedDigest) else {
                throw RemoteApprovalVerificationError.requestDigestMismatch
            }
        } else if requireCanonicalDigest {
            throw RemoteApprovalVerificationError.missingCanonicalDigest
        }

        // Enforce watchOS policy:
        // - Ephemeral secret-entry requests can NEVER be approved on Watch (no password entry surface).
        // - High-assurance requests remain default OFF on Watch unless explicitly opted in.
        if response.deviceClass == .watch, response.action != .deny {
            if expectedRequest.requiresEphemeralSecretInput || response.action == .submitSecret {
                throw RemoteApprovalVerificationError.watchHighRiskDisallowed
            }
            if expectedRequest.requiresHighAssuranceApproval, !expectedRequest.allowWatchHighRiskApprovals {
                throw RemoteApprovalVerificationError.watchHighRiskDisallowed
            }
        }

        // Fail closed: prevent a secret-less `.approve` from an older/incapable device from winning
        // the race on an ephemeral-secret request (or `.submitSecret` on non-secret requests).
        if response.action != .deny {
            if expectedRequest.requiresEphemeralSecretInput {
                guard response.action == .submitSecret else {
                    throw RemoteApprovalVerificationError.invalidActionForRequest
                }
                guard response.encryptedSecret != nil else {
                    throw RemoteApprovalVerificationError.missingEncryptedSecret
                }
            } else if response.action == .submitSecret {
                throw RemoteApprovalVerificationError.invalidActionForRequest
            }
        }

        let transcript = SignedRemoteApprovalResponse.canonicalTranscript(
            requestID: response.requestID,
            deviceID: response.deviceID,
            deviceClass: response.deviceClass,
            requestDigest: response.requestDigest,
            action: response.action,
            challengeNonce: response.challengeNonce,
            encryptedSecret: response.encryptedSecret,
            unwrappedDEKs: response.unwrappedDEKs
        )
        if let assertion = response.webAuthnAssertion {
            guard response.deviceClass == .webPasskey else {
                throw RemoteApprovalVerificationError.invalidSignature
            }
            let expectedChallenge = WebAuthnVerifier.base64URLEncode(Data(SHA256.hash(data: transcript)))
            let expectedOrigin = "https://\(assertion.rpID)"
            do {
                _ = try WebAuthnVerifier.verifyAssertion(
                    publicKeyX963: pairedDevice.publicKeyX963,
                    storedSignCount: 0,
                    authenticatorData: assertion.authenticatorData,
                    clientDataJSON: assertion.clientDataJSON,
                    signature: assertion.signatureDER,
                    expectedChallenge: expectedChallenge,
                    expectedOrigin: expectedOrigin,
                    expectedRPID: assertion.rpID,
                    requireUserVerification: true
                )
            } catch {
                throw RemoteApprovalVerificationError.invalidSignature
            }
        } else {
            guard SoftwareDeviceKeyProvider.verify(
                signatureDER: response.signatureDER,
                for: transcript,
                publicKeyX963: pairedDevice.publicKeyX963
            ) else {
                throw RemoteApprovalVerificationError.invalidSignature
            }
        }

        let authMethod: ApprovalAuthMethod
        switch response.deviceClass {
        case .watch:
            authMethod = .remoteWatchDeviceKey
        case .mac:
            authMethod = .remoteMacDeviceKey
        case .webPasskey:
            authMethod = .remotePasskey
        case .iPhone, .iPad:
            authMethod = .remoteIOSDeviceKey
        }

        switch response.action {
        case .deny:
            return .denied(reason: "Denied on \(pairedDevice.deviceName).")
        case .approve:
            return .approved(
                method: authMethod,
                cacheEligible: false,
                grantedAt: now,
                deviceName: pairedDevice.deviceName
            )
        case .approveForSession:
            return .approved(
                method: authMethod,
                cacheEligible: !expectedRequest.requiresHighAssuranceApproval,
                grantedAt: now,
                deviceName: pairedDevice.deviceName
            )
        case .submitSecret:
            return .approved(
                method: authMethod,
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

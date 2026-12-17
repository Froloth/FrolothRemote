import CryptoKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import Testing

@Suite("Push Notification Improvements")
struct PushNotificationImprovementsTests {
    @Test func nonSecretSummaryNeverLeaksSecretMetadata() throws {
        let secretKey = "PROD_STRIPE_LIVE_SECRET_KEY"
        let secretDomain = "vault.internal.example"
        let secretReason = "deploy-token-998877"
        let secretCommand = "curl -H 'Authorization: Bearer topsecret' https://api.example"

        let request = ApprovalRequest(
            keys: [secretKey],
            action: ApprovalActionKind.run.rawValue,
            domain: secretDomain,
            reason: secretReason,
            commandSummary: secretCommand,
            callerProcess: "secret-agent-cli",
            workingDirectory: "/Users/private/secrets"
        )
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: Data([1, 2, 3]))
        let payload = try ApprovalRelayCodec.encode(envelope)

        let summary = ApprovalPushSummaryBuilder.nonSecretSummary(from: payload)
        #expect(summary == ApprovalActionKind.run.displayTitle)
        #expect(!summary.contains(secretKey))
        #expect(!summary.contains(secretDomain))
        #expect(!summary.contains(secretReason))
        #expect(!summary.contains("topsecret"))
        #expect(!summary.contains("/Users/private"))
        #expect(summary.count <= ApprovalPushSummaryBuilder.maxLength)
    }

    @Test func nonSecretSummaryHandlesSpecialActionsAndFallbacks() {
        let unlock = ApprovalRequest(keys: [], action: ApprovalActionKind.unlockMacVault.rawValue)
        #expect(ApprovalPushSummaryBuilder.nonSecretSummary(for: unlock) == "Mac 보관함 잠금 해제")

        let permanentLease = ApprovalRequest(
            keys: ["API_KEY"],
            action: ApprovalActionKind.issueLease.rawValue,
            leaseScopeDigest: "scope|permanent=true|v1"
        )
        #expect(ApprovalPushSummaryBuilder.nonSecretSummary(for: permanentLease) == "영구 접근 권한 발급")

        let unknownAction = ApprovalRequest(keys: ["SECRET_X"], action: "unknown_custom_action")
        #expect(ApprovalPushSummaryBuilder.nonSecretSummary(for: unknownAction) == ApprovalPushSummaryBuilder.defaultSummary)

        let corruptSummary = ApprovalPushSummaryBuilder.nonSecretSummary(from: Data("not-json".utf8))
        #expect(corruptSummary == ApprovalPushSummaryBuilder.defaultSummary)

        let longMultiline = "line1\nline2\r" + String(repeating: "가", count: 120)
        let sanitized = ApprovalPushSummaryBuilder.sanitize(longMultiline)
        #expect(sanitized != nil)
        #expect(sanitized?.contains("\n") == false)
        #expect(sanitized?.contains("\r") == false)
        #expect((sanitized?.count ?? 0) == ApprovalPushSummaryBuilder.maxLength)
    }

    @Test func routerParsesV4AndV5SubscriptionsAndExtractsRequestMetadata() {
        let reqID = UUID()

        let alertMeta = CloudKitNotificationRouter.parse(
            zoneName: "ApprovalRelayZone",
            subscriptionID: CloudKitApprovalSubscriptionIDs.alertQueryV5,
            recordName: "req-\(reqID.uuidString)",
            recordFields: [
                "requestID": reqID.uuidString,
                "summary": "Mac 보관함 잠금 해제",
            ]
        )
        #expect(alertMeta.kind == .approvalRelayChanged)
        #expect(!alertMeta.isDismissal)
        #expect(alertMeta.requestID == reqID)
        #expect(alertMeta.summary == "Mac 보관함 잠금 해제")

        let v5Dismiss = CloudKitNotificationRouter.parse(
            zoneName: "ApprovalRelayZone",
            subscriptionID: CloudKitApprovalSubscriptionIDs.dismissQueryV5,
            recordName: "dismiss-\(reqID.uuidString)",
            recordFields: nil
        )
        #expect(v5Dismiss.kind == .approvalRelayChanged)
        #expect(v5Dismiss.isDismissal)
        #expect(v5Dismiss.requestID == reqID)

        let v4Dismiss = CloudKitNotificationRouter.parse(
            zoneName: "ApprovalRelayZone",
            subscriptionID: CloudKitApprovalSubscriptionIDs.legacyV4Dismiss,
            recordName: nil,
            recordFields: nil
        )
        #expect(v4Dismiss.kind == .approvalRelayChanged)
        #expect(v4Dismiss.isDismissal)
        #expect(v4Dismiss.requestID == nil)

        let threadOnly = CloudKitNotificationRouter.parse(
            userInfo: [
                "zoneName": "ApprovalRelayZone",
                "aps": ["thread-id": CloudKitPushMetadata.threadIdentifier(for: reqID)],
            ]
        )
        #expect(threadOnly.kind == .approvalRelayChanged)
        #expect(threadOnly.requestID == reqID)
    }

    @Test func deliveredNotificationMatchingIsScopedToTargetRequestID() {
        let firstID = UUID()
        let secondID = UUID()
        let firstThread = CloudKitPushMetadata.threadIdentifier(for: firstID)

        #expect(CloudKitPushMetadata.matchesDeliveredNotification(
            requestIdentifier: firstThread,
            threadIdentifier: "",
            userInfo: [:],
            targetRequestID: firstID
        ))
        #expect(CloudKitPushMetadata.matchesDeliveredNotification(
            requestIdentifier: "apns-random-id",
            threadIdentifier: firstThread,
            userInfo: [:],
            targetRequestID: firstID
        ))
        #expect(CloudKitPushMetadata.matchesDeliveredNotification(
            requestIdentifier: "apns-random-id",
            threadIdentifier: "",
            userInfo: [CloudKitPushMetadata.userInfoRequestIDKey: firstID.uuidString],
            targetRequestID: firstID
        ))
        #expect(!CloudKitPushMetadata.matchesDeliveredNotification(
            requestIdentifier: firstThread,
            threadIdentifier: firstThread,
            userInfo: [CloudKitPushMetadata.userInfoRequestIDKey: firstID.uuidString],
            targetRequestID: secondID
        ))
    }

    @Test func relayRetentionPolicyExpiresOldRelayRecordsButNeverTrustedDevices() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let expiredDate = now.addingTimeInterval(-(24 * 60 * 60 + 1))
        let boundaryDate = now.addingTimeInterval(-(24 * 60 * 60))
        let ancientDate = now.addingTimeInterval(-(30 * 24 * 60 * 60))

        #expect(RelayZoneRetentionPolicy.isExpired(recordType: "ApprovalRelayRequest", timestamp: expiredDate, now: now))
        #expect(RelayZoneRetentionPolicy.isExpired(recordType: "ApprovalRelayResponse", timestamp: expiredDate, now: now))
        #expect(RelayZoneRetentionPolicy.isExpired(recordType: "ApprovalRelayDismissal", timestamp: expiredDate, now: now))
        #expect(!RelayZoneRetentionPolicy.isExpired(recordType: "ApprovalRelayRequest", timestamp: boundaryDate, now: now))
        #expect(!RelayZoneRetentionPolicy.isExpired(recordType: "ApprovalRelayRequest", timestamp: nil, now: now))
        #expect(!RelayZoneRetentionPolicy.isExpired(recordType: "TrustedDeviceKey", timestamp: ancientDate, now: now))

        #expect(RelayZoneRetentionPolicy.shouldPrune(lastPrunedAt: nil, now: now))
        #expect(!RelayZoneRetentionPolicy.shouldPrune(lastPrunedAt: now.addingTimeInterval(-3599), now: now))
        #expect(RelayZoneRetentionPolicy.shouldPrune(lastPrunedAt: now.addingTimeInterval(-3600), now: now))
    }

    @Test func relayDeltaStateAppliesChangesDeletionsAndTokenReset() {
        var state = RelayZoneDeltaState<String, String>()
        #expect(!state.hasChangeToken)

        state.apply(changed: ["req-1": "p1", "req-2": "p2"], deleted: [], hasChangeToken: true)
        #expect(state.hasChangeToken)
        #expect(state.records == ["req-1": "p1", "req-2": "p2"])

        state.apply(changed: ["resp-1": "r1"], deleted: ["req-2"], hasChangeToken: true)
        #expect(state.records == ["req-1": "p1", "resp-1": "r1"])

        state.reset()
        #expect(!state.hasChangeToken)
        #expect(state.records.isEmpty)
    }

    @Test func webAuthnFIDOApprovalRoundTripVerifiesAndFailsClosedOnTampering() throws {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let privateKey = P256.Signing.PrivateKey()
        let passkeyDeviceID = UUID()
        let pairedPasskey = DeviceKeyDescriptor(
            deviceID: passkeyDeviceID,
            deviceName: "iPhone (패스키)",
            publicKeyX963: privateKey.publicKey.x963Representation,
            pairedAt: now
        )
        let request = ApprovalRequest(
            keys: ["API_TOKEN"],
            action: ApprovalActionKind.run.rawValue,
            requiredAuthLevel: .strict,
            createdAt: now,
            timeoutSeconds: 60
        )
        let nonce = Data([11, 22, 33, 44, 55, 66, 77, 88])
        let digest = CanonicalRequestDigest.compute(for: request, challengeNonce: nonce)
        let rpID = "remotesudo.example"

        func makeSignedResponse(
            action: RemoteApprovalAction = .approve,
            flags: UInt8 = 0x05,
            clientRPID: String = rpID,
            authRPID: String = rpID,
            challengeAction: RemoteApprovalAction? = nil
        ) throws -> SignedRemoteApprovalResponse {
            let challengeData = SignedRemoteApprovalResponse.webAuthnChallenge(
                requestID: request.id,
                deviceID: passkeyDeviceID,
                requestDigest: digest,
                action: challengeAction ?? action,
                challengeNonce: nonce
            )
            let challengeB64URL = WebAuthnVerifier.base64URLEncode(challengeData)
            let clientDataDict: [String: Any] = [
                "type": "webauthn.get",
                "challenge": challengeB64URL,
                "origin": "https://\(clientRPID)",
                "crossOrigin": false,
            ]
            let clientDataJSON = try JSONSerialization.data(withJSONObject: clientDataDict)
            var authData = Data(SHA256.hash(data: Data(authRPID.utf8)))
            authData.append(flags)
            var signCountBE = UInt32(1).bigEndian
            authData.append(Data(bytes: &signCountBE, count: 4))

            var signedPayload = Data(authData)
            signedPayload.append(Data(SHA256.hash(data: clientDataJSON)))
            let sigDER = try privateKey.signature(for: signedPayload).derRepresentation

            let assertion = WebAuthnApprovalAssertion(
                credentialID: Data([1, 2, 3, 4]),
                rpID: rpID,
                authenticatorData: authData,
                clientDataJSON: clientDataJSON,
                signatureDER: sigDER
            )
            return SignedRemoteApprovalResponse.createWebAuthnSigned(
                requestID: request.id,
                deviceID: passkeyDeviceID,
                requestDigest: digest,
                action: action,
                challengeNonce: nonce,
                assertion: assertion,
                issuedAt: now
            )
        }

        let valid = try makeSignedResponse()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let roundTripped = try decoder.decode(SignedRemoteApprovalResponse.self, from: try encoder.encode(valid))

        let decision = try RemoteApprovalVerifier.verify(
            response: roundTripped,
            expectedRequest: request,
            expectedChallengeNonce: nonce,
            pairedDevice: pairedPasskey,
            now: now.addingTimeInterval(5)
        )
        #expect(decision == .approved(
            method: .remotePasskey,
            cacheEligible: false,
            grantedAt: now.addingTimeInterval(5),
            deviceName: "iPhone (패스키)"
        ))

        // Missing UV flag (UP-only 0x01) must fail closed.
        let noUV = try makeSignedResponse(flags: 0x01)
        #expect(throws: RemoteApprovalVerificationError.invalidSignature) {
            _ = try RemoteApprovalVerifier.verify(
                response: noUV, expectedRequest: request, expectedChallengeNonce: nonce, pairedDevice: pairedPasskey, now: now
            )
        }

        // Action mismatch between challenge and response must fail closed.
        let tamperedAction = try makeSignedResponse(action: .approveForSession, challengeAction: .approve)
        #expect(throws: RemoteApprovalVerificationError.invalidSignature) {
            _ = try RemoteApprovalVerifier.verify(
                response: tamperedAction, expectedRequest: request, expectedChallengeNonce: nonce, pairedDevice: pairedPasskey, now: now
            )
        }

        // RP ID mismatch must fail closed.
        let wrongRP = try makeSignedResponse(clientRPID: "evil.example")
        #expect(throws: RemoteApprovalVerificationError.invalidSignature) {
            _ = try RemoteApprovalVerifier.verify(
                response: wrongRP, expectedRequest: request, expectedChallengeNonce: nonce, pairedDevice: pairedPasskey, now: now
            )
        }

        // Non-.webPasskey response deviceClass carrying a WebAuthn assertion must fail closed.
        let wrongDeviceClassResponse = SignedRemoteApprovalResponse(
            requestID: valid.requestID,
            deviceID: valid.deviceID,
            deviceClass: .iPhone,
            requestDigest: valid.requestDigest,
            action: valid.action,
            challengeNonce: valid.challengeNonce,
            issuedAt: valid.issuedAt,
            signatureDER: valid.signatureDER,
            webAuthnAssertion: valid.webAuthnAssertion
        )
        #expect(throws: RemoteApprovalVerificationError.invalidSignature) {
            _ = try RemoteApprovalVerifier.verify(
                response: wrongDeviceClassResponse, expectedRequest: request, expectedChallengeNonce: nonce, pairedDevice: pairedPasskey, now: now
            )
        }
    }

    @Test func pushApprovalActionsExposeFIDOWhenPasskeyRegisteredAndRoundTripHandoffURL() throws {
        let standard = ApprovalPresentation(
            request: ApprovalRequest(keys: ["KEY"], action: ApprovalActionKind.run.rawValue)
        )
        let strict = ApprovalPresentation(
            request: ApprovalRequest(keys: ["KEY"], action: ApprovalActionKind.run.rawValue, requiredAuthLevel: .strict)
        )
        let secretEntry = ApprovalPresentation(
            request: ApprovalRequest(keys: [], action: ApprovalActionKind.requestSecretEntry.rawValue)
        )
        let settings = DeviceSettings()

        #expect(PushApprovalActionID.availableActions(
            for: standard, deviceClass: .iPhone, settings: settings, fidoPasskeyAvailable: true
        ) == [.approve, .approveFIDO, .approveSession, .deny])

        #expect(PushApprovalActionID.availableActions(
            for: strict, deviceClass: .iPhone, settings: settings, fidoPasskeyAvailable: true
        ) == [.approve, .approveFIDO, .deny])

        #expect(PushApprovalActionID.availableActions(
            for: secretEntry, deviceClass: .iPhone, settings: settings, fidoPasskeyAvailable: true
        ) == [.openApp, .deny])

        let reqID = UUID()
        let handoff = PushApprovalHandoff(requestID: reqID, action: .approveFIDO)
        let url = try #require(handoff.url())
        let parsed = try #require(PushApprovalHandoff(url: url))
        #expect(parsed.requestID == reqID)
        #expect(parsed.action == .approveFIDO)
    }

    @Test func foregroundAutoUnlockGateDoesNotLoopAcrossInactiveTransitions() {
        var gate = ForegroundAutoUnlockGate()

        // First active entry triggers auto-unlock once.
        let first = gate.consumeAutoUnlockAttempt(
            isSceneActive: true,
            isLocked: true,
            isUnlockInFlight: false,
            hasPendingPushWork: false,
            hasBlockingErrorOrBanner: false
        )
        #expect(first)

        // Transient .inactive (Face ID / Touch ID / permission modal) -> .active MUST NOT re-trigger.
        let whileInactive = gate.consumeAutoUnlockAttempt(
            isSceneActive: false,
            isLocked: true,
            isUnlockInFlight: true,
            hasPendingPushWork: false,
            hasBlockingErrorOrBanner: false
        )
        #expect(!whileInactive)
        let afterReturningActive = gate.consumeAutoUnlockAttempt(
            isSceneActive: true,
            isLocked: true,
            isUnlockInFlight: false,
            hasPendingPushWork: false,
            hasBlockingErrorOrBanner: false
        )
        #expect(!afterReturningActive)

        // True background round-trip re-arms a single auto-unlock on next .active.
        gate.didEnterBackground()
        let afterBackground = gate.consumeAutoUnlockAttempt(
            isSceneActive: true,
            isLocked: true,
            isUnlockInFlight: false,
            hasPendingPushWork: false,
            hasBlockingErrorOrBanner: false
        )
        #expect(afterBackground)

        // Explicit user lock while active suppresses immediate auto-re-prompt.
        gate.didEnterBackground()
        gate.markManualAttemptOrLock()
        let afterExplicitLock = gate.consumeAutoUnlockAttempt(
            isSceneActive: true,
            isLocked: true,
            isUnlockInFlight: false,
            hasPendingPushWork: false,
            hasBlockingErrorOrBanner: false
        )
        #expect(!afterExplicitLock)

        // Pending push handoff suppresses auto-unlock without consuming the foreground attempt.
        gate.didEnterBackground()
        let whilePushPending = gate.consumeAutoUnlockAttempt(
            isSceneActive: true,
            isLocked: true,
            isUnlockInFlight: false,
            hasPendingPushWork: true,
            hasBlockingErrorOrBanner: false
        )
        #expect(!whilePushPending)
        #expect(!gate.hasAttemptedThisForeground)
    }
}

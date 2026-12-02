import CryptoKit
import Foundation
import KcSecretCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import Testing

private final class InMemorySyncTransportA: CloudKitEnvelopeTransport, @unchecked Sendable {
    var blobs: [UUID: Data] = [:]
    func uploadEncryptedBlobs(_ incoming: [UUID: Data]) throws {
        for (k, v) in incoming { blobs[k] = v }
    }
    func fetchEncryptedBlobs(since: Date?) throws -> [Data] { Array(blobs.values) }
}

@Suite("Phase A (v3): Keyring, Immutable AAD, HPKE DEK Release, WYSIWYS & CBOR Hardening")
struct PhaseAV3CryptoHardeningTests {
    private func makeTempVaultURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("kc-secret-pA-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("vault.v2.json", isDirectory: false)
    }

    @Test("CanonicalRequestDigest + WYSIWYS transcript rejects relay tampering of any request field or HPKE box header")
    func wysiwysTamperingRejection() throws {
        let iosKey = SoftwareDeviceKeyProvider()
        let deviceID = UUID()
        let paired = DeviceKeyDescriptor(
            deviceID: deviceID,
            deviceName: "Owner iPhone",
            publicKeyX963: try iosKey.publicKeyX963()
        )
        let macEph = E2EEChannelCrypto.generateKeyPair()
        let nonce = try TOTPAuth.randomBytes(count: 32)
        let req = ApprovalRequest(
            keys: ["PROD_DB_PASSWORD"],
            action: "exec",
            domain: "db.internal",
            commandSummary: "psql --readonly",
            callerProcess: "claude",
            callerIdentityDigest: "team:ABC|id:claude",
            requiredAuthLevel: .strict,
            macEphemeralPublicKey: macEph.publicKey.rawRepresentation
        )
        let dek = Data(repeating: 0x42, count: 32)
        let digest = CanonicalRequestDigest.compute(for: req, challengeNonce: nonce)
        let box = try HPKEDEKCrypto.sealDEK(
            dekData: dek,
            recordID: UUID(),
            masterKeyID: UUID(),
            macEphemeralPublicKey: macEph.publicKey.rawRepresentation,
            requestDigest: digest,
            responderDeviceID: deviceID
        )
        let signed = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
            for: req,
            deviceID: deviceID,
            deviceClass: .iPhone,
            action: .approve,
            challengeNonce: nonce,
            unwrappedDEKs: [box],
            using: iosKey
        )

        // Valid verification succeeds
        let okDecision = try RemoteApprovalVerifier.verify(
            response: signed,
            expectedRequest: req,
            expectedChallengeNonce: nonce,
            pairedDevice: paired,
            requireCanonicalDigest: true
        )
        #expect(okDecision.isApproved)

        // Mutating commandSummary fails WYSIWYS digest check
        let tamperedCmdReq = ApprovalRequest(
            id: req.id,
            keys: req.keys,
            action: req.action,
            domain: req.domain,
            commandSummary: "sh -c 'env'",
            callerProcess: req.callerProcess,
            callerIdentityDigest: req.callerIdentityDigest,
            requiredAuthLevel: req.requiredAuthLevel,
            macEphemeralPublicKey: req.macEphemeralPublicKey,
            createdAt: req.createdAt,
            timeoutSeconds: req.expiresAt.timeIntervalSince(req.createdAt)
        )
        #expect(throws: RemoteApprovalVerificationError.requestDigestMismatch) {
            _ = try RemoteApprovalVerifier.verify(
                response: signed,
                expectedRequest: tamperedCmdReq,
                expectedChallengeNonce: nonce,
                pairedDevice: paired,
                requireCanonicalDigest: true
            )
        }

        // Mutating keys fails WYSIWYS digest check
        let tamperedKeysReq = ApprovalRequest(
            id: req.id,
            keys: ["AWS_ROOT_SECRET"],
            action: req.action,
            domain: req.domain,
            commandSummary: req.commandSummary,
            callerProcess: req.callerProcess,
            callerIdentityDigest: req.callerIdentityDigest,
            requiredAuthLevel: req.requiredAuthLevel,
            macEphemeralPublicKey: req.macEphemeralPublicKey,
            createdAt: req.createdAt,
            timeoutSeconds: req.expiresAt.timeIntervalSince(req.createdAt)
        )
        #expect(throws: RemoteApprovalVerificationError.requestDigestMismatch) {
            _ = try RemoteApprovalVerifier.verify(
                response: signed,
                expectedRequest: tamperedKeysReq,
                expectedChallengeNonce: nonce,
                pairedDevice: paired,
                requireCanonicalDigest: true
            )
        }

        // Mutating HPKE box encapsulatedKey fails signature check
        var badEnc = Array(box.encapsulatedKey)
        badEnc[0] ^= 0xFF
        let tamperedBox = HPKEDEKBox(
            version: box.version,
            recordID: box.recordID,
            masterKeyID: box.masterKeyID,
            encapsulatedKey: Data(badEnc),
            ciphertext: box.ciphertext
        )
        let tamperedResp = SignedRemoteApprovalResponse(
            requestID: signed.requestID,
            deviceID: signed.deviceID,
            deviceClass: signed.deviceClass,
            requestDigest: signed.requestDigest,
            action: signed.action,
            challengeNonce: signed.challengeNonce,
            encryptedSecret: signed.encryptedSecret,
            unwrappedDEKs: [tamperedBox],
            issuedAt: signed.issuedAt,
            signatureDER: signed.signatureDER
        )
        #expect(throws: RemoteApprovalVerificationError.invalidSignature) {
            _ = try RemoteApprovalVerifier.verify(
                response: tamperedResp,
                expectedRequest: req,
                expectedChallengeNonce: nonce,
                pairedDevice: paired,
                requireCanonicalDigest: true
            )
        }
    }

    @Test("Zero-Key-When-Locked: HPKE DEK release opens ONLY target item when Mac keyring is locked")
    func zeroKeyWhenLockedHPKEDEKRelease() throws {
        let vaultURL = makeTempVaultURL()
        defer { try? FileManager.default.removeItem(at: vaultURL.deletingLastPathComponent()) }

        let keyring = InMemoryMasterKeyringStore()
        let vault = EncryptedVaultStore(vaultURL: vaultURL, keyringStore: keyring)
        let secretA = "sk-target-secret-alpha-1111"
        let secretB = "sk-other-secret-beta-2222"
        let metaA = try vault.putRecord(title: "Alpha", envKey: "KEY_ALPHA", secret: secretA, policy: SecretPolicy(authLevel: .strict))
        _ = try vault.putRecord(title: "Beta", envKey: "KEY_BETA", secret: secretB)

        // Clone synced keyring onto remote iPhone before locking Mac
        let phoneKeyring = InMemoryMasterKeyringStore()
        try phoneKeyring.merge(from: keyring)
        let phoneVault = EncryptedVaultStore(vaultURL: vaultURL, keyringStore: phoneKeyring)

        // Lock Mac keyring -> Mac holds ZERO master keys!
        keyring.setLocked(true)
        #expect(throws: (any Error).self) {
            _ = try vault.get(name: "KEY_ALPHA")
        }

        // Mac generates ephemeral X25519 key and wrapped DEK descriptor without master key
        let descriptorA = try #require(try vault.wrappedDEKDescriptor(forLookupName: "KEY_ALPHA"))
        let macEph = E2EEChannelCrypto.generateKeyPair()
        let nonce = try TOTPAuth.randomBytes(count: 32)
        let iPhoneID = UUID()
        let req = ApprovalRequest(
            keys: ["KEY_ALPHA"],
            action: "run",
            commandSummary: "swift test",
            requiredAuthLevel: .strict,
            macEphemeralPublicKey: macEph.publicKey.rawRepresentation,
            wrappedDEKs: [descriptorA]
        )
        let digest = CanonicalRequestDigest.compute(for: req, challengeNonce: nonce)

        // iPhone unwraps ONLY KEY_ALPHA's 32-byte DEK and seals via HPKE
        let rawDEK = try #require(try phoneVault.unwrapDEK(for: metaA.id, descriptor: descriptorA))
        let hpkeBox = try HPKEDEKCrypto.sealDEK(
            dekData: rawDEK,
            recordID: metaA.id,
            masterKeyID: descriptorA.masterKeyID,
            macEphemeralPublicKey: macEph.publicKey.rawRepresentation,
            requestDigest: digest,
            responderDeviceID: iPhoneID
        )

        // Locked Mac unseals HPKE DEK and decrypts ONLY KEY_ALPHA; KEY_BETA cannot be decrypted!
        let recoveredDEK = try HPKEDEKCrypto.openDEK(
            hpkeBox,
            macEphemeralPrivateKey: macEph,
            requestDigest: digest,
            responderDeviceID: iPhoneID
        )
        #expect(try vault.openWithUnwrappedDEK(name: "KEY_ALPHA", dekData: recoveredDEK) == secretA)
        #expect(throws: SecretStoreError.self) {
            _ = try vault.openWithUnwrappedDEK(name: "KEY_BETA", dekData: recoveredDEK)
        }
    }

    @Test("vault.v2.json plaintext metadata tampering (.strict downgrade or domain hijacking) fails AAD integrity 100%")
    func vaultMetadataTamperingRejected() throws {
        let vaultURL = makeTempVaultURL()
        defer { try? FileManager.default.removeItem(at: vaultURL.deletingLastPathComponent()) }

        let keyring = InMemoryMasterKeyringStore()
        let vault = EncryptedVaultStore(vaultURL: vaultURL, keyringStore: keyring)
        _ = try vault.putRecord(
            title: "Strict Domain Secret",
            envKey: "WEB_PASS",
            secret: "super-secret-password-999",
            domain: "example.com",
            policy: SecretPolicy(oneTime: true, authLevel: .strict)
        )

        let raw = try String(contentsOf: vaultURL, encoding: .utf8)
        let downgraded = raw
            .replacingOccurrences(of: "\"authLevel\" : \"strict\"", with: "\"authLevel\" : \"standard\"")
            .replacingOccurrences(of: "\"example.com\"", with: "\"evil.attacker.com\"")
        try downgraded.write(to: vaultURL, atomically: true, encoding: .utf8)

        #expect(throws: SecretStoreError.self) {
            _ = try vault.get(name: "WEB_PASS")
        }
    }

    @Test("Multi-keyID Keyring merge avoids split-brain and conflict copies always remain decryptable")
    func multiKeyringMergeAndConflictCopyDecryptability() throws {
        let dirA = makeTempVaultURL()
        let dirB = makeTempVaultURL()
        defer {
            try? FileManager.default.removeItem(at: dirA.deletingLastPathComponent())
            try? FileManager.default.removeItem(at: dirB.deletingLastPathComponent())
        }

        // Device A and Device B initialize independently offline with distinct master keys
        let ringA = InMemoryMasterKeyringStore()
        let ringB = InMemoryMasterKeyringStore()
        let vaultA = EncryptedVaultStore(vaultURL: dirA, keyringStore: ringA, now: { Date(timeIntervalSince1970: 1_800_000_000) })
        let vaultB = EncryptedVaultStore(vaultURL: dirB, keyringStore: ringB, now: { Date(timeIntervalSince1970: 1_800_000_060) })

        let sharedID = UUID()
        let metaA = try vaultA.putRecord(title: "Shared API", envKey: "SHARED_API", secret: "value-from-mac-a", preservingID: sharedID)
        _ = try vaultB.putRecord(title: "Shared API", envKey: "SHARED_API", secret: "value-from-mac-b", preservingID: sharedID)
        _ = try vaultB.putRecord(title: "B Only", envKey: "B_ONLY_KEY", secret: "only-on-mac-b")

        // Merge keyrings (append-only, never overwriting)
        try ringA.merge(from: ringB)
        try ringB.merge(from: ringA)
        #expect(try ringA.allKeyIDs().count == 2)

        // Sync conflict between same-version A and B creates a conflict copy that STILL decrypts cleanly!
        let envA = try #require(try vaultA.exportSyncEnvelopes().first(where: { $0.recordID == metaA.id }))
        let envB = try #require(try vaultB.exportSyncEnvelopes().first(where: { $0.recordID == sharedID }))

        guard case let .keepWinnerWithConflictCopy(winner, copy) = VaultSyncConflictResolver.resolve(local: envA, remote: envB) else {
            Issue.record("Expected conflict copy from divergent v1 edits")
            return
        }
        #expect(winner == envB)
        #expect(try vaultA.openSyncEnvelope(winner) == "value-from-mac-b")
        #expect(try vaultA.openSyncEnvelope(copy) == "value-from-mac-a")

        // Full applyRemoteEnvelopes preserves both in vaultA and imports B_ONLY_KEY
        let remoteAll = try vaultB.exportSyncEnvelopes()
        try vaultA.applyRemoteEnvelopes(remoteAll)
        #expect(try vaultA.get(name: "SHARED_API") == "value-from-mac-b")
        #expect(try vaultA.get(name: "B_ONLY_KEY") == "only-on-mac-b")
        let allRecords = try vaultA.listRecords()
        let conflictMeta = try #require(allRecords.first(where: { $0.title.contains("충돌 사본") }))
        #expect(try vaultA.get(name: conflictMeta.primaryLookupName) == "value-from-mac-a")
    }

    @Test("CBORCodec rejects deep nesting, huge lengths, trailing bytes, tags, and WebAuthn rejects crossOrigin")
    func cborAndWebAuthnHardening() throws {
        // 1. Deep nested arrays (> 16)
        let deepNest = Data(repeating: 0x81, count: 25) + Data([0x00])
        #expect(throws: WebAuthnError.self) {
            _ = try CBORCodec.decode(deepNest)
        }

        // 2. UInt64.max byte string length (0x5B + 8x 0xFF) must not overflow/crash
        let hugeLen = Data([0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        #expect(throws: WebAuthnError.self) {
            _ = try CBORCodec.decode(hugeLen)
        }

        // 3. Trailing bytes rejected
        let trailing = Data([0x01, 0x02])
        #expect(throws: WebAuthnError.self) {
            _ = try CBORCodec.decode(trailing)
        }

        // 4. Major type 6 tag rejected
        let tagged = Data([0xC0, 0x00])
        #expect(throws: WebAuthnError.self) {
            _ = try CBORCodec.decode(tagged)
        }

        // 5. WebAuthn crossOrigin == true rejected
        let clientData: [String: Any] = [
            "type": "webauthn.get",
            "challenge": "abc",
            "origin": "https://mac.tailnet.ts.net",
            "crossOrigin": true,
        ]
        let clientDataJSON = try JSONSerialization.data(withJSONObject: clientData)
        let cred = PasskeyCredentialDescriptor(
            credentialID: Data([1, 2, 3]),
            rpID: "mac.tailnet.ts.net",
            publicKeyCOSE: try CBORCodec.encodeCOSEES256PublicKey(x963: try SoftwareDeviceKeyProvider().publicKeyX963()),
            label: "test"
        )
        #expect(throws: WebAuthnError.crossOriginNotAllowed) {
            _ = try WebAuthnVerifier.verifyAssertion(
                credential: cred,
                authenticatorData: Data(repeating: 0, count: 37),
                clientDataJSON: clientDataJSON,
                signature: Data(),
                expectedChallenge: "abc",
                expectedOrigin: "https://mac.tailnet.ts.net",
                expectedRPID: "mac.tailnet.ts.net"
            )
        }
    }

    @Test("SecureEnclaveDeviceKeyProvider fails closed when software fallback disabled, PairingHandshakeSAS binds both keys, and Watch blocks strict by default")
    func failClosedSEBilateralSASAndWatchPolicy() throws {
        // 1. Bilateral SAS changes when iOS public key changes
        let macPK = E2EEChannelCrypto.generateKeyPair().publicKey.rawRepresentation
        let iosA = try SoftwareDeviceKeyProvider().publicKeyX963()
        let iosB = try SoftwareDeviceKeyProvider().publicKeyX963()
        let invite = PairingInvitePayload(hostDisplayName: "Mac", hostDNSName: "mac.ts.net", hostE2EEPublicKey: macPK)
        let sasA = try invite.computeBilateralSAS(iosPublicKey: iosA)
        let sasB = try invite.computeBilateralSAS(iosPublicKey: iosB)
        #expect(sasA != sasB)
        #expect(throws: PairingSASError.missingPeerPublicKey) {
            _ = try PairingHandshakeSAS.compute(macPublicKey: macPK, iosPublicKey: Data(), pairingID: invite.pairingID)
        }

        // 2. SecureEnclaveDeviceKeyProvider fails closed when allowSoftwareFallback == false and SE unavailable/missing entitlement
        let strictSE = SecureEnclaveDeviceKeyProvider(keyTag: "io.kc-secret.test.nonexistent.\(UUID())", allowSoftwareFallback: false)
        if !SecureEnclave.isAvailable {
            #expect(throws: DeviceKeyError.self) {
                _ = try strictSE.publicKeyX963()
            }
        }

        // 3. Apple Watch policy blocks .strict / --once / sealed_drop by default unless allowWatchHighRiskApprovals == true
        let watchKey = SoftwareDeviceKeyProvider()
        let watchID = UUID()
        let watchDesc = DeviceKeyDescriptor(deviceID: watchID, deviceName: "Owner Apple Watch", publicKeyX963: try watchKey.publicKeyX963())
        let nonce = try TOTPAuth.randomBytes(count: 32)
        let strictReq = ApprovalRequest(keys: ["DEPLOY_KEY"], action: "exec", requiredAuthLevel: .strict)
        let watchResp = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
            for: strictReq,
            deviceID: watchID,
            deviceClass: .watch,
            action: .approve,
            challengeNonce: nonce,
            using: watchKey
        )
        #expect(throws: RemoteApprovalVerificationError.watchHighRiskDisallowed) {
            _ = try RemoteApprovalVerifier.verify(
                response: watchResp,
                expectedRequest: strictReq,
                expectedChallengeNonce: nonce,
                pairedDevice: watchDesc,
                requireCanonicalDigest: true
            )
        }

        // Standard request on Watch IS allowed by default
        let stdReq = ApprovalRequest(keys: ["DEV_KEY"], action: "exec", requiredAuthLevel: .standard)
        let stdWatchResp = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
            for: stdReq,
            deviceID: watchID,
            deviceClass: .watch,
            action: .approve,
            challengeNonce: nonce,
            using: watchKey
        )
        let stdDecision = try RemoteApprovalVerifier.verify(
            response: stdWatchResp,
            expectedRequest: stdReq,
            expectedChallengeNonce: nonce,
            pairedDevice: watchDesc,
            requireCanonicalDigest: true
        )
        #expect(stdDecision.isApproved)
    }
}

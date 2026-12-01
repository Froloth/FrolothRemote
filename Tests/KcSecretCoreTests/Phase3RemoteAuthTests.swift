import CryptoKit
import Foundation
import KcSecretCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Testing

private struct StubPasswordVerifier: SystemPasswordVerifier {
    let expectedPassword: String
    func verifyCurrentUserPassword(_ password: String) -> Bool {
        password == expectedPassword
    }
}

private final class StubTouchIDUnlocker: LocalAuthenticator, @unchecked Sendable {
    var callCount = 0
    func availability() -> LocalAuthAvailability {
        LocalAuthAvailability(canAuthenticate: true, biometryKind: "touch_id", passcodeFallbackAvailable: true)
    }
    func authenticate(reason: String) throws -> ApprovalAuthMethod {
        callCount += 1
        return .localBiometrics
    }
}

@Suite("Phase 3: WebAuthn Passkey, E2EE Remote Web & System Password Fallback")
struct Phase3RemoteAuthTests {
    private func makeTempDir() -> URL {
        URL(fileURLWithPath: "/tmp/kcsec-p3-\(UUID().uuidString.prefix(8))", isDirectory: true)
    }

    private func makeClientDataJSON(type: String, challenge: String, origin: String) -> Data {
        let obj: [String: String] = ["type": type, "challenge": challenge, "origin": origin]
        return (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
    }

    private func makeAttestationObject(
        rpID: String,
        credentialID: Data,
        publicKey: P256.Signing.PublicKey,
        signCount: UInt32 = 1,
        flags: UInt8 = 0x45 // UP (0x01) | UV (0x04) | AT (0x40)
    ) throws -> Data {
        var authData = Data(SHA256.hash(data: Data(rpID.utf8)))
        authData.append(flags)
        var beCount = signCount.bigEndian
        authData.append(Data(bytes: &beCount, count: 4))
        authData.append(Data(repeating: 0xAA, count: 16)) // AAGUID
        var credLen = UInt16(credentialID.count).bigEndian
        authData.append(Data(bytes: &credLen, count: 2))
        authData.append(credentialID)
        let coseKey = try CBORCodec.encodeCOSEES256PublicKey(x963: publicKey.x963Representation)
        authData.append(coseKey)

        return CBORCodec.encode(.map([
            (.text("fmt"), .text("none")),
            (.text("attStmt"), .map([])),
            (.text("authData"), .bytes(authData)),
        ]))
    }

    private func makeAssertionAuthData(rpID: String, signCount: UInt32, flags: UInt8 = 0x05) -> Data {
        var authData = Data(SHA256.hash(data: Data(rpID.utf8)))
        authData.append(flags)
        var beCount = signCount.bigEndian
        authData.append(Data(bytes: &beCount, count: 4))
        return authData
    }

    private func signAssertion(
        privateKey: P256.Signing.PrivateKey,
        authData: Data,
        clientDataJSON: Data
    ) throws -> Data {
        var payload = Data(authData)
        payload.append(Data(SHA256.hash(data: clientDataJSON)))
        let sig = try privateKey.signature(for: payload)
        return sig.derRepresentation
    }

    @Test("WebAuthnVerifier validates ES256 CBOR/COSE registration, assertion, RP ID, challenge replay, and signCount rollback")
    func webAuthnVerificationAndGuards() throws {
        let rpID = "mac.tail0001.ts.net"
        let origin = "https://mac.tail0001.ts.net"
        let privateKey = P256.Signing.PrivateKey()
        let credID = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])

        let challengeStore = WebAuthnChallengeStore()
        let regChallenge = try challengeStore.issueChallenge()
        #expect(challengeStore.consumeChallenge(regChallenge) == true)
        // Replay of the same challenge must fail
        #expect(challengeStore.consumeChallenge(regChallenge) == false)

        let regClientData = makeClientDataJSON(type: "webauthn.create", challenge: regChallenge, origin: origin)
        let attestation = try makeAttestationObject(
            rpID: rpID,
            credentialID: credID,
            publicKey: privateKey.publicKey,
            signCount: 1
        )

        let descriptor = try WebAuthnVerifier.verifyRegistration(
            attestationObject: attestation,
            clientDataJSON: regClientData,
            expectedChallenge: regChallenge,
            expectedOrigin: origin,
            expectedRPID: rpID,
            label: "iPhone Passkey"
        )
        #expect(descriptor.credentialID == credID)
        #expect(descriptor.signCount == 1)

        // Valid assertion with incremented signCount (1 -> 2)
        let authChallenge = try challengeStore.issueChallenge()
        let authClientData = makeClientDataJSON(type: "webauthn.get", challenge: authChallenge, origin: origin)
        let authData = makeAssertionAuthData(rpID: rpID, signCount: 2)
        let signature = try signAssertion(privateKey: privateKey, authData: authData, clientDataJSON: authClientData)

        let updatedCount = try WebAuthnVerifier.verifyAssertion(
            credential: descriptor,
            authenticatorData: authData,
            clientDataJSON: authClientData,
            signature: signature,
            expectedChallenge: authChallenge,
            expectedOrigin: origin,
            expectedRPID: rpID
        )
        #expect(updatedCount == 2)

        // Wrong RP ID fails
        let badRPAuthData = makeAssertionAuthData(rpID: "evil.example.com", signCount: 3)
        let badRPSig = try signAssertion(privateKey: privateKey, authData: badRPAuthData, clientDataJSON: authClientData)
        #expect(throws: WebAuthnError.rpIDHashMismatch) {
            _ = try WebAuthnVerifier.verifyAssertion(
                credential: descriptor,
                authenticatorData: badRPAuthData,
                clientDataJSON: authClientData,
                signature: badRPSig,
                expectedChallenge: authChallenge,
                expectedOrigin: origin,
                expectedRPID: rpID
            )
        }

        // SignCount rollback (stored=1, received=1) fails
        let rollbackAuthData = makeAssertionAuthData(rpID: rpID, signCount: 1)
        let rollbackSig = try signAssertion(privateKey: privateKey, authData: rollbackAuthData, clientDataJSON: authClientData)
        #expect(throws: WebAuthnError.signCountRollback(stored: 1, received: 1)) {
            _ = try WebAuthnVerifier.verifyAssertion(
                credential: descriptor,
                authenticatorData: rollbackAuthData,
                clientDataJSON: authClientData,
                signature: rollbackSig,
                expectedChallenge: authChallenge,
                expectedOrigin: origin,
                expectedRPID: rpID
            )
        }

        // Wrong signing key fails
        let otherKey = P256.Signing.PrivateKey()
        let badSig = try signAssertion(privateKey: otherKey, authData: authData, clientDataJSON: authClientData)
        #expect(throws: WebAuthnError.invalidSignature) {
            _ = try WebAuthnVerifier.verifyAssertion(
                credential: descriptor,
                authenticatorData: authData,
                clientDataJSON: authClientData,
                signature: badSig,
                expectedChallenge: authChallenge,
                expectedOrigin: origin,
                expectedRPID: rpID
            )
        }
    }

    @Test("RemotePasswordFallbackGuard enforces default OFF, exponential backoff, 5-failure 15m lockout, and Touch ID unlock")
    func remotePasswordFallbackGuardPolicy() throws {
        final class MutableClock: @unchecked Sendable {
            var current: Date
            init(_ initial: Date = Date(timeIntervalSince1970: 1_800_000_000)) { self.current = initial }
        }
        final class ToggleBox: @unchecked Sendable {
            var enabled = false
        }

        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let clock = MutableClock()
        let toggle = ToggleBox()
        let audit = AuditLogStore(fileURL: dir.appendingPathComponent("audit.json"))
        let guardObj = RemotePasswordFallbackGuard(
            verifier: StubPasswordVerifier(expectedPassword: "correct-mac-password"),
            auditLog: audit,
            isEnabled: { toggle.enabled },
            now: { clock.current }
        )

        // Default OFF blocks even correct password and zeroizes buffer
        var pwd1 = Data("correct-mac-password".utf8)
        #expect(guardObj.verify(passwordUTF8: &pwd1, callerLabel: "Safari", keys: ["API_KEY"]) == .disabled)
        #expect(pwd1.isEmpty)

        // Enable fallback -> verify exponential backoff 2s -> 5s -> 15s -> 30s -> 5th locks for 15m
        toggle.enabled = true
        let expectedBackoffs = [2, 5, 15, 30]
        for (idx, backoff) in expectedBackoffs.enumerated() {
            var wrong = Data("wrong-pass".utf8)
            let res = guardObj.verify(passwordUTF8: &wrong, callerLabel: "Safari", keys: ["API_KEY"])
            #expect(wrong.isEmpty)
            #expect(res == .failed(remainingAttempts: 4 - idx, nextBackoffSeconds: backoff))

            // Immediate retry during backoff is rejected
            var retry = Data("correct-mac-password".utf8)
            if case .backoffActive = guardObj.verify(passwordUTF8: &retry, callerLabel: "Safari", keys: ["API_KEY"]) {
                // expected
            } else {
                Issue.record("Expected backoffActive")
            }
            clock.current = clock.current.addingTimeInterval(TimeInterval(backoff + 1))
        }

        // 5th consecutive failure triggers 15-minute global lockout
        var fifthWrong = Data("wrong-pass-5".utf8)
        let lockedRes = guardObj.verify(passwordUTF8: &fifthWrong, callerLabel: "Safari", keys: ["API_KEY"])
        if case let .lockedOut(unlockAt) = lockedRes {
            #expect(Int(unlockAt.timeIntervalSince(clock.current)) == 900)
        } else {
            Issue.record("Expected lockedOut on 5th failure")
        }

        // Even correct password is blocked while locked out
        var blockedGood = Data("correct-mac-password".utf8)
        if case .lockedOut = guardObj.verify(passwordUTF8: &blockedGood, callerLabel: "Safari", keys: ["API_KEY"]) {
            // expected
        } else {
            Issue.record("Expected lockedOut during cooldown")
        }

        // Local Mac Touch ID clears lockout immediately
        let touchID = StubTouchIDUnlocker()
        try guardObj.unlockEarlyWithLocalAuth(using: touchID)
        #expect(touchID.callCount == 1)

        var goodAfterUnlock = Data("correct-mac-password".utf8)
        #expect(guardObj.verify(passwordUTF8: &goodAfterUnlock, callerLabel: "Safari", keys: ["API_KEY"]) == .verified)

        // Audit log must never contain password plaintext
        let auditDisk = try String(contentsOf: dir.appendingPathComponent("audit.json"), encoding: .utf8)
        #expect(!auditDisk.contains("correct-mac-password"))
        #expect(!auditDisk.contains("wrong-pass"))
    }

    @Test("RemoteWebSessionV2 pins #pk= fragment, blocks cross-site, verifies Passkey + E2EE secret, and hides password tab by default")
    func remoteWebSessionPasskeyE2EEEndToEnd() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let rpID = "my-mac.tail0001.ts.net"
        let origin = "https://my-mac.tail0001.ts.net"
        let passkeyStore = PasskeyCredentialStore(fileURL: dir.appendingPathComponent("passkeys.json"))
        let passwordGuard = RemotePasswordFallbackGuard(
            verifier: StubPasswordVerifier(expectedPassword: "mac-pass"),
            isEnabled: { false }
        )

        let session = try RemoteWebSessionV2(
            keyName: "STRIPE_SECRET_KEY",
            reason: "Run billing test",
            rpID: rpID,
            expectedOrigin: origin,
            passkeyStore: passkeyStore,
            passwordGuard: passwordGuard
        )

        // 1. URL contains #pk= fragment
        let url = session.sessionURL(baseURL: origin)
        #expect(url.contains("#pk="))

        // 2. GET renders page without password fallback tab when OFF
        let getResp = session.handle(request: RemoteWebRequest(method: "GET", path: session.basePath)) { _ in }
        #expect(getResp.statusCode == 200)
        let html = String(decoding: getResp.body, as: UTF8.self)
        #expect(html.contains("Approve with Passkey"))
        #expect(!html.contains("macOS System Password Fallback"))

        // 3. Cross-site POST is blocked
        let crossSite = session.handle(
            request: RemoteWebRequest(
                method: "POST",
                path: "\(session.basePath)/passkey/verify",
                headers: ["sec-fetch-site": "cross-site"]
            )
        ) { _ in }
        #expect(crossSite.statusCode == 403)

        // 4. Password fallback POST is rejected while OFF
        let pwdBlocked = session.handle(
            request: RemoteWebRequest(method: "POST", path: "\(session.basePath)/password/verify", body: Data("{}".utf8))
        ) { _ in }
        #expect(pwdBlocked.statusCode == 403)

        // 5. Register Passkey via POST /passkey/register
        let pkPrivate = P256.Signing.PrivateKey()
        let credID = Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
        let regChallenge = session.activeChallenge
        let regClientData = makeClientDataJSON(type: "webauthn.create", challenge: regChallenge, origin: origin)
        let attObj = try makeAttestationObject(rpID: rpID, credentialID: credID, publicKey: pkPrivate.publicKey)
        let regBody = try JSONSerialization.data(withJSONObject: [
            "csrf": session.csrfToken,
            "label": "Test iPhone",
            "attestationObject": RemoteWebSessionV2.base64URLEncode(attObj),
            "clientDataJSON": RemoteWebSessionV2.base64URLEncode(regClientData),
        ])
        let regResp = session.handle(
            request: RemoteWebRequest(method: "POST", path: "\(session.basePath)/passkey/register", body: regBody)
        ) { _ in }
        #expect(regResp.statusCode == 200)
        #expect(passkeyStore.list().count == 1)

        // 6. Verify Passkey + submit E2EE secret via POST /passkey/verify
        let secretValue = "sk_live_e2ee_passkey_secret_999888777"
        let verifyChallenge = session.activeChallenge
        let authClientData = makeClientDataJSON(type: "webauthn.get", challenge: verifyChallenge, origin: origin)
        let authData = makeAssertionAuthData(rpID: rpID, signCount: 2)
        let sig = try signAssertion(privateKey: pkPrivate, authData: authData, clientDataJSON: authClientData)

        let sealedBox = try E2EEChannelCrypto.sealForPeer(
            plaintext: try JSONSerialization.data(withJSONObject: ["secret": secretValue]),
            recipientPublicKeyData: session.ephemeralPublicKeyData,
            contextInfo: RemoteWebSessionV2.e2eeContextInfo
        )
        let encodedBox = try JSONSerialization.jsonObject(with: try JSONEncoder().encode(sealedBox))
        let verifyBody = try JSONSerialization.data(withJSONObject: [
            "csrf": session.csrfToken,
            "credentialID": RemoteWebSessionV2.base64URLEncode(credID),
            "authenticatorData": RemoteWebSessionV2.base64URLEncode(authData),
            "clientDataJSON": RemoteWebSessionV2.base64URLEncode(authClientData),
            "signature": RemoteWebSessionV2.base64URLEncode(sig),
            "encryptedPayload": encodedBox,
        ])

        var savedSecret: String?
        let verifyResp = session.handle(
            request: RemoteWebRequest(method: "POST", path: "\(session.basePath)/passkey/verify", body: verifyBody)
        ) { value in
            savedSecret = value
        }
        #expect(verifyResp.statusCode == 200)
        #expect(savedSecret == secretValue)
        let verifyJSON = String(decoding: verifyResp.body, as: UTF8.self)
        #expect(!verifyJSON.contains(secretValue))
        #expect(verifyJSON.contains("\"verified_by\":\"remote_passkey\""))

        // 7. Reusing completed session returns 410 Gone
        let replayResp = session.handle(request: RemoteWebRequest(method: "GET", path: session.basePath)) { _ in }
        #expect(replayResp.statusCode == 410)
    }

    @Test("CLI request --remote --json reports structured auth_unavailable when Swiftail endpoint is not active")
    func cliRemoteRequestStructuredJSON() {
        let output = CapturedOutput()
        let runner = AppRunner(store: InMemorySecretStore(), output: output)
        let code = runner.run(arguments: ["request", "API_TOKEN", "--remote", "--json"])
        #expect(code == AgentExitCode.authUnavailable.rawValue)
        #expect(output.stdout.contains("\"error\":\"auth_unavailable\""))
        #expect(output.stdout.contains("\"next_action\""))
    }
}

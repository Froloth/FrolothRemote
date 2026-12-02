#if os(macOS)
import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage

public struct RemoteWebRequest: Equatable, Sendable {
    public let method: String
    public let path: String
    public let headers: [String: String]
    public let body: Data

    public init(method: String, path: String, headers: [String: String] = [:], body: Data = Data()) {
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body
    }

    public func header(_ name: String) -> String? {
        headers[name.lowercased()]
    }
}

public struct RemoteWebResponse: Equatable, Sendable {
    public let statusCode: Int
    public let reasonPhrase: String
    public let contentType: String
    public let cspNonce: String?
    public let body: Data

    public init(
        statusCode: Int,
        reasonPhrase: String,
        contentType: String,
        cspNonce: String? = nil,
        body: Data
    ) {
        self.statusCode = statusCode
        self.reasonPhrase = reasonPhrase
        self.contentType = contentType
        self.cspNonce = cspNonce
        self.body = body
    }

    public static func html(_ statusCode: Int, _ reason: String, _ html: String, cspNonce: String? = nil) -> RemoteWebResponse {
        RemoteWebResponse(
            statusCode: statusCode,
            reasonPhrase: reason,
            contentType: "text/html; charset=utf-8",
            cspNonce: cspNonce,
            body: Data(html.utf8)
        )
    }

    public static func json(_ statusCode: Int, _ reason: String, _ object: [String: Any]) -> RemoteWebResponse {
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
        return RemoteWebResponse(
            statusCode: statusCode,
            reasonPhrase: reason,
            contentType: "application/json; charset=utf-8",
            body: data
        )
    }

    public func serialize() -> Data {
        let scriptSrc = cspNonce.map { "'nonce-\($0)'" } ?? "'none'"
        var headerText = "HTTP/1.1 \(statusCode) \(reasonPhrase)\r\n"
        headerText += "Content-Type: \(contentType)\r\n"
        headerText += "Content-Length: \(body.count)\r\n"
        headerText += "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n"
        headerText += "Pragma: no-cache\r\n"
        headerText += "Referrer-Policy: no-referrer\r\n"
        headerText += "X-Frame-Options: DENY\r\n"
        headerText += "X-Content-Type-Options: nosniff\r\n"
        headerText += "Content-Security-Policy: default-src 'none'; script-src \(scriptSrc); style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'\r\n"
        headerText += "Connection: close\r\n\r\n"
        var result = Data(headerText.utf8)
        result.append(body)
        return result
    }
}

public struct RemoteWebCompletion: Equatable, Sendable {
    public let keyName: String
    public let maskedPreview: String
    public let byteCount: Int
    public let verifiedBy: ApprovalAuthMethod
    public let policy: SecretPolicy

    public init(
        keyName: String,
        maskedPreview: String,
        byteCount: Int,
        verifiedBy: ApprovalAuthMethod,
        policy: SecretPolicy
    ) {
        self.keyName = keyName
        self.maskedPreview = maskedPreview
        self.byteCount = byteCount
        self.verifiedBy = verifiedBy
        self.policy = policy
    }
}

/// Phase 3 E2EE remote web handoff & approval session:
/// - Ephemeral X25519 key pair pinned in URL `#pk=<base64url(pk_mac)>` fragment (never sent to proxies/relays).
/// - Primary authentication: WebAuthn FIDO2 Passkey (ES256 / P-256).
/// - Optional fallback: macOS system password via `RemotePasswordFallbackGuard` (default OFF, E2EE encrypted, 5-failure lockout).
public final class RemoteWebSessionV2: @unchecked Sendable {
    public static let e2eeContextInfo = Data("kc-secret-remote-web-v2".utf8)

    public enum State: Equatable, Sendable {
        case active
        case completed(RemoteWebCompletion)
        case burned
        case expired
    }

    public let keyName: String
    public let reason: String?
    public let secretPolicy: SecretPolicy
    public let sessionToken: String
    public let csrfToken: String
    public let rpID: String
    public let expectedOrigin: String
    public let expiresAt: Date

    private let ephemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey
    public let ephemeralPublicKeyBase64URL: String
    public let challengeStore: WebAuthnChallengeStore
    public let passkeyStore: PasskeyCredentialStore
    public let passwordGuard: RemotePasswordFallbackGuard
    public let auditLog: AuditLogStore?

    public private(set) var state: State = .active
    private var currentWebAuthnChallenge: String

    public var basePath: String { "/s/\(sessionToken)" }

    public init(
        keyName: String,
        reason: String? = nil,
        secretPolicy: SecretPolicy = .persistent,
        rpID: String,
        expectedOrigin: String,
        passkeyStore: PasskeyCredentialStore,
        passwordGuard: RemotePasswordFallbackGuard,
        challengeStore: WebAuthnChallengeStore = WebAuthnChallengeStore(),
        auditLog: AuditLogStore? = nil,
        timeoutSeconds: TimeInterval = 300,
        now: Date = Date()
    ) throws {
        self.keyName = keyName
        self.reason = reason
        self.secretPolicy = secretPolicy
        self.sessionToken = try TOTPAuth.randomURLSafeToken(byteCount: 32)
        self.csrfToken = try TOTPAuth.randomURLSafeToken(byteCount: 32)
        self.rpID = rpID
        self.expectedOrigin = expectedOrigin
        self.expiresAt = now.addingTimeInterval(timeoutSeconds)
        self.ephemeralPrivateKey = E2EEChannelCrypto.generateKeyPair()
        self.ephemeralPublicKeyBase64URL = Self.base64URLEncode(ephemeralPrivateKey.publicKey.rawRepresentation)
        self.challengeStore = challengeStore
        self.passkeyStore = passkeyStore
        self.passwordGuard = passwordGuard
        self.auditLog = auditLog
        self.currentWebAuthnChallenge = try challengeStore.issueChallenge(ttlSeconds: timeoutSeconds)
    }

    /// Returns the full one-time HTTPS URL with `#pk=<base64url(pk_mac)>` fragment pinning.
    /// Fragments are never transmitted in HTTP requests, preventing proxy/relay MITM substitution.
    public func sessionURL(baseURL: String) -> String {
        let trimmed = baseURL.hasSuffix("/") ? String(baseURL.dropLast()) : baseURL
        return "\(trimmed)\(basePath)#pk=\(ephemeralPublicKeyBase64URL)"
    }

    public var activeChallenge: String {
        currentWebAuthnChallenge
    }

    public var ephemeralPublicKeyData: Data {
        ephemeralPrivateKey.publicKey.rawRepresentation
    }

    public func checkExpiry(now: Date) {
        if case .active = state, now >= expiresAt {
            state = .expired
        }
    }

    public func handle(
        request: RemoteWebRequest,
        now: Date = Date(),
        onVerifiedSecret: (String) throws -> Void
    ) -> RemoteWebResponse {
        checkExpiry(now: now)

        switch state {
        case .completed:
            return .json(410, "Gone", ["ok": false, "error": "session_completed"])
        case .burned:
            return .json(410, "Gone", ["ok": false, "error": "session_burned"])
        case .expired:
            return .json(410, "Gone", ["ok": false, "error": "session_expired"])
        case .active:
            break
        }

        if request.method == "GET", TOTPAuth.constantTimeEqual(request.path, basePath) {
            return renderPage(now: now)
        }

        if request.method == "POST" {
            if let fetchSite = request.header("sec-fetch-site")?.lowercased(),
               fetchSite == "cross-site" {
                return .json(403, "Forbidden", ["ok": false, "error": "cross_site_blocked"])
            }

            if TOTPAuth.constantTimeEqual(request.path, "\(basePath)/passkey/register") {
                return handlePasskeyRegister(request: request, now: now)
            }
            if TOTPAuth.constantTimeEqual(request.path, "\(basePath)/passkey/verify") {
                return handlePasskeyVerify(request: request, now: now, onVerifiedSecret: onVerifiedSecret)
            }
            if TOTPAuth.constantTimeEqual(request.path, "\(basePath)/password/verify") {
                return handlePasswordVerify(request: request, now: now, onVerifiedSecret: onVerifiedSecret)
            }
        }

        return .json(404, "Not Found", ["ok": false, "error": "not_found"])
    }

    // MARK: - Passkey Registration

    private struct PasskeyRegisterBody: Decodable {
        let csrf: String
        let label: String?
        let attestationObject: String
        let clientDataJSON: String
    }

    private func handlePasskeyRegister(request: RemoteWebRequest, now: Date) -> RemoteWebResponse {
        guard let body = try? JSONDecoder().decode(PasskeyRegisterBody.self, from: request.body) else {
            return .json(400, "Bad Request", ["ok": false, "error": "invalid_json"])
        }
        guard TOTPAuth.constantTimeEqual(body.csrf, csrfToken) else {
            return .json(403, "Forbidden", ["ok": false, "error": "invalid_csrf"])
        }
        guard challengeStore.consumeChallenge(currentWebAuthnChallenge) else {
            return .json(403, "Forbidden", ["ok": false, "error": "challenge_expired"])
        }
        guard let attData = Self.base64URLDecode(body.attestationObject),
              let clientData = Self.base64URLDecode(body.clientDataJSON) else {
            return .json(400, "Bad Request", ["ok": false, "error": "invalid_base64url"])
        }

        do {
            let descriptor = try WebAuthnVerifier.verifyRegistration(
                attestationObject: attData,
                clientDataJSON: clientData,
                expectedChallenge: currentWebAuthnChallenge,
                expectedOrigin: expectedOrigin,
                expectedRPID: rpID,
                requireUserVerification: true,
                label: body.label ?? "Passkey",
                createdAt: now
            )
            passkeyStore.save(descriptor)
            // Issue a fresh single-use challenge for subsequent verification.
            currentWebAuthnChallenge = (try? challengeStore.issueChallenge()) ?? ""
            return .json(200, "OK", [
                "ok": true,
                "credential_id": Self.base64URLEncode(descriptor.credentialID),
                "next_challenge": currentWebAuthnChallenge,
            ])
        } catch {
            return .json(403, "Forbidden", ["ok": false, "error": "passkey_registration_failed", "detail": String(describing: error)])
        }
    }

    // MARK: - Passkey Verification + E2EE Secret Submission

    private struct PasskeyVerifyBody: Decodable {
        let csrf: String
        let credentialID: String
        let authenticatorData: String
        let clientDataJSON: String
        let signature: String
        let encryptedPayload: E2EESealedBox
    }

    private struct DecryptedSecretPayload: Decodable {
        let secret: String
    }

    private func handlePasskeyVerify(
        request: RemoteWebRequest,
        now: Date,
        onVerifiedSecret: (String) throws -> Void
    ) -> RemoteWebResponse {
        guard let body = try? JSONDecoder().decode(PasskeyVerifyBody.self, from: request.body) else {
            return .json(400, "Bad Request", ["ok": false, "error": "invalid_json"])
        }
        guard TOTPAuth.constantTimeEqual(body.csrf, csrfToken) else {
            return .json(403, "Forbidden", ["ok": false, "error": "invalid_csrf"])
        }
        guard challengeStore.consumeChallenge(currentWebAuthnChallenge) else {
            return .json(403, "Forbidden", ["ok": false, "error": "challenge_expired"])
        }
        guard let credID = Self.base64URLDecode(body.credentialID),
              let authData = Self.base64URLDecode(body.authenticatorData),
              let clientData = Self.base64URLDecode(body.clientDataJSON),
              let sigData = Self.base64URLDecode(body.signature),
              let credential = passkeyStore.credential(forID: credID) else {
            return .json(403, "Forbidden", ["ok": false, "error": "unknown_passkey"])
        }

        do {
            let newSignCount = try WebAuthnVerifier.verifyAssertion(
                credential: credential,
                authenticatorData: authData,
                clientDataJSON: clientData,
                signature: sigData,
                expectedChallenge: currentWebAuthnChallenge,
                expectedOrigin: expectedOrigin,
                expectedRPID: rpID,
                requireUserVerification: true
            )
            passkeyStore.updateSignCount(forCredentialID: credID, newCount: newSignCount)

            var decrypted = try E2EEChannelCrypto.openFromPeer(
                body.encryptedPayload,
                recipientPrivateKey: ephemeralPrivateKey,
                contextInfo: Self.e2eeContextInfo
            )
            defer { MemoryZeroizer.zeroize(&decrypted) }

            let payload = try JSONDecoder().decode(DecryptedSecretPayload.self, from: decrypted)
            let trimmed = payload.secret.trimmingCharacters(in: .newlines)
            guard !trimmed.isEmpty else {
                return .json(400, "Bad Request", ["ok": false, "error": "empty_secret"])
            }

            try onVerifiedSecret(trimmed)
            let completion = RemoteWebCompletion(
                keyName: keyName,
                maskedPreview: maskSecret(trimmed),
                byteCount: trimmed.utf8.count,
                verifiedBy: .remotePasskey,
                policy: secretPolicy
            )
            state = .completed(completion)
            auditLog?.record(AuditEntry(
                timestamp: now,
                action: "remote_web_handoff",
                keys: [keyName],
                callerProcess: "RemoteBrowser",
                outcome: .approved,
                authMethod: .remotePasskey
            ))

            return .json(200, "OK", [
                "ok": true,
                "key": completion.keyName,
                "masked": completion.maskedPreview,
                "bytes": completion.byteCount,
                "verified_by": ApprovalAuthMethod.remotePasskey.rawValue,
            ])
        } catch {
            return .json(403, "Forbidden", ["ok": false, "error": "passkey_verification_failed"])
        }
    }

    // MARK: - Optional macOS System Password Fallback (Default OFF, E2EE)

    private struct PasswordVerifyBody: Decodable {
        let csrf: String
        let encryptedPayload: E2EESealedBox
    }

    private struct DecryptedPasswordAndSecretPayload: Decodable {
        let password: String
        let secret: String
    }

    private func handlePasswordVerify(
        request: RemoteWebRequest,
        now: Date,
        onVerifiedSecret: (String) throws -> Void
    ) -> RemoteWebResponse {
        guard passwordGuard.isEnabled else {
            return .json(403, "Forbidden", [
                "ok": false,
                "error": "password_fallback_disabled",
                "message": "Remote macOS system password fallback is OFF. Enable it in KCSecretMac Settings or use Passkey.",
            ])
        }
        guard let body = try? JSONDecoder().decode(PasswordVerifyBody.self, from: request.body) else {
            return .json(400, "Bad Request", ["ok": false, "error": "invalid_json"])
        }
        guard TOTPAuth.constantTimeEqual(body.csrf, csrfToken) else {
            return .json(403, "Forbidden", ["ok": false, "error": "invalid_csrf"])
        }

        var decrypted: Data
        do {
            decrypted = try E2EEChannelCrypto.openFromPeer(
                body.encryptedPayload,
                recipientPrivateKey: ephemeralPrivateKey,
                contextInfo: Self.e2eeContextInfo
            )
        } catch {
            return .json(400, "Bad Request", ["ok": false, "error": "e2ee_decryption_failed"])
        }
        defer { MemoryZeroizer.zeroize(&decrypted) }

        guard let parsed = try? JSONDecoder().decode(DecryptedPasswordAndSecretPayload.self, from: decrypted) else {
            return .json(400, "Bad Request", ["ok": false, "error": "invalid_payload"])
        }

        var passwordUTF8 = Data(parsed.password.utf8)
        let attempt = passwordGuard.verify(
            passwordUTF8: &passwordUTF8,
            callerLabel: "RemoteBrowser",
            keys: [keyName]
        )

        switch attempt {
        case .disabled:
            return .json(403, "Forbidden", ["ok": false, "error": "password_fallback_disabled"])
        case let .backoffActive(retryAfter):
            return .json(429, "Too Many Requests", [
                "ok": false,
                "error": "backoff_active",
                "retry_after_seconds": retryAfter,
            ])
        case let .failed(remaining, nextBackoff):
            return .json(403, "Forbidden", [
                "ok": false,
                "error": "invalid_password",
                "remaining_attempts": remaining,
                "retry_after_seconds": nextBackoff,
            ])
        case .lockedOut:
            state = .burned
            return .json(403, "Forbidden", [
                "ok": false,
                "error": "session_burned_locked_out",
            ])
        case .verified:
            let trimmed = parsed.secret.trimmingCharacters(in: .newlines)
            guard !trimmed.isEmpty else {
                return .json(400, "Bad Request", ["ok": false, "error": "empty_secret"])
            }
            do {
                try onVerifiedSecret(trimmed)
            } catch {
                return .json(500, "Internal Server Error", ["ok": false, "error": "storage_failed"])
            }
            let completion = RemoteWebCompletion(
                keyName: keyName,
                maskedPreview: maskSecret(trimmed),
                byteCount: trimmed.utf8.count,
                verifiedBy: .remoteSystemPassword,
                policy: secretPolicy
            )
            state = .completed(completion)
            return .json(200, "OK", [
                "ok": true,
                "key": completion.keyName,
                "masked": completion.maskedPreview,
                "bytes": completion.byteCount,
                "verified_by": ApprovalAuthMethod.remoteSystemPassword.rawValue,
            ])
        }
    }

    // MARK: - Responsive E2EE Web UI

    private func renderPage(now: Date) -> RemoteWebResponse {
        let nonce = (try? TOTPAuth.randomURLSafeToken(byteCount: 16)) ?? "nonce"
        let remaining = max(0, Int(expiresAt.timeIntervalSince(now)))
        let allowPassword = passwordGuard.isEnabled
        let safeKey = Self.escapeHTML(keyName)
        let reasonBlock = reason.map { "<p class=\"reason\">\(Self.escapeHTML($0))</p>" } ?? ""
        let passwordTab = allowPassword ? """
        <section id="password-panel" class="card">
          <h2>macOS System Password Fallback</h2>
          <label for="mac-password">macOS Login Password (E2EE)</label>
          <input id="mac-password" type="password" autocomplete="current-password" placeholder="System password">
          <button id="btn-password" type="button">Verify Password &amp; Send E2EE</button>
        </section>
        """ : ""

        let html = """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>kc-secret v2 · Passkey E2EE Handoff</title>
          <style>
            :root { color-scheme: light dark; }
            body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 24px 16px; display: flex; justify-content: center; }
            main { width: 100%; max-width: 440px; border: 1px solid rgba(127,127,127,0.3); border-radius: 14px; padding: 20px; }
            h1 { font-size: 1.2rem; margin: 0 0 8px; }
            h2 { font-size: 1rem; margin: 16px 0 8px; }
            .key { font-family: ui-monospace, SFMono-Regular, monospace; font-weight: 600; }
            .meta { font-size: 0.85rem; opacity: 0.75; margin-bottom: 14px; }
            .reason { padding: 10px 12px; border-radius: 8px; background: rgba(127,127,127,0.12); font-size: 0.9rem; }
            label { display: block; font-size: 0.9rem; font-weight: 600; margin: 12px 0 6px; }
            input { width: 100%; box-sizing: border-box; font-size: 1rem; padding: 11px 12px; border-radius: 8px; border: 1px solid rgba(127,127,127,0.4); }
            button { width: 100%; margin-top: 14px; padding: 12px; font-size: 1rem; font-weight: 600; border: 0; border-radius: 10px; background: #007aff; color: #fff; cursor: pointer; }
          </style>
        </head>
        <body>
          <main>
            <h1>Secure E2EE Handoff</h1>
            <div class="meta">Target key: <span class="key">\(safeKey)</span> · Expires in ~\(remaining)s</div>
            \(reasonBlock)
            <label for="secret">Secret Value</label>
            <input id="secret" type="password" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="Paste or type secret" required>
            <button id="btn-passkey" type="button">Approve with Passkey (Face ID / Touch ID)</button>
            <button id="btn-register-passkey" type="button" style="background:#34c759;margin-top:8px;">Register New Passkey First</button>
            \(passwordTab)
            <p id="status" class="meta" style="margin-top:14px;">End-to-end encrypted with X25519 key pinned in URL fragment (#pk=). Relays and AI agents never see plaintext.</p>
          </main>
          <script nonce="\(nonce)">
            const cfg = {
              csrf: "\(Self.escapeHTML(csrfToken))",
              rpID: "\(Self.escapeHTML(rpID))",
              challenge: "\(Self.escapeHTML(currentWebAuthnChallenge))",
              basePath: "\(Self.escapeHTML(basePath))",
              keyName: "\(safeKey)",
              passwordFallbackEnabled: \(allowPassword ? "true" : "false")
            };
            window.__KC_SECRET_SESSION__ = cfg;

            function b64urlToBytes(str) {
              let b64 = str.replace(/-/g, '+').replace(/_/g, '/');
              while (b64.length % 4 !== 0) b64 += '=';
              return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
            }
            function bytesToB64url(buf) {
              return btoa(String.fromCharCode(...new Uint8Array(buf)))
                .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
            }
            function bytesToB64(buf) {
              return btoa(String.fromCharCode(...new Uint8Array(buf)));
            }
            function setStatus(msg) {
              document.getElementById('status').textContent = msg;
            }
            async function encryptPayload(jsonObj) {
              const m = /pk=([A-Za-z0-9_-]+)/.exec(location.hash || '');
              if (!m) throw new Error('Missing #pk= fragment key in URL.');
              const rawPeer = b64urlToBytes(m[1]);
              const spkiHeader = new Uint8Array([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x6e,0x03,0x21,0x00]);
              const spki = new Uint8Array(spkiHeader.length + rawPeer.length);
              spki.set(spkiHeader, 0);
              spki.set(rawPeer, spkiHeader.length);
              const peerKey = await crypto.subtle.importKey('spki', spki, { name: 'X25519' }, false, []);
              const ephem = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
              const rawEphemPub = new Uint8Array(await crypto.subtle.exportKey('spki', ephem.publicKey)).slice(-32);
              const sharedBits = await crypto.subtle.deriveBits({ name: 'X25519', public: peerKey }, ephem.privateKey, 256);
              const ikm = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
              const salt = crypto.getRandomValues(new Uint8Array(32));
              const aesKey = await crypto.subtle.deriveKey(
                { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('kc-secret-remote-web-v2') },
                ikm,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt']
              );
              const iv = crypto.getRandomValues(new Uint8Array(12));
              const pt = new TextEncoder().encode(JSON.stringify(jsonObj));
              const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, pt));
              const combined = new Uint8Array(iv.length + ct.length);
              combined.set(iv, 0);
              combined.set(ct, iv.length);
              return {
                version: 1,
                ephemeralPublicKey: bytesToB64(rawEphemPub),
                salt: bytesToB64(salt),
                ciphertext: bytesToB64(combined)
              };
            }

            document.getElementById('btn-register-passkey').addEventListener('click', async () => {
              try {
                if (!navigator.credentials || !navigator.credentials.create) {
                  throw new Error('WebAuthn navigator.credentials.create is unavailable.');
                }
                const cred = await navigator.credentials.create({
                  publicKey: {
                    challenge: b64urlToBytes(cfg.challenge),
                    rp: { name: 'KCSecret', id: cfg.rpID },
                    user: { id: new TextEncoder().encode('owner'), name: 'owner', displayName: 'KCSecret Owner' },
                    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
                    authenticatorSelection: { userVerification: 'required' },
                    timeout: 60000
                  }
                });
                const res = await fetch(cfg.basePath + '/passkey/register', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({
                    csrf: cfg.csrf,
                    label: 'Browser Passkey',
                    attestationObject: bytesToB64url(cred.response.attestationObject),
                    clientDataJSON: bytesToB64url(cred.response.clientDataJSON)
                  })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Registration failed');
                cfg.challenge = data.next_challenge || cfg.challenge;
                setStatus('Passkey registered. Click Approve with Passkey to submit secret.');
              } catch (err) {
                setStatus('Passkey registration error: ' + err.message);
              }
            });

            document.getElementById('btn-passkey').addEventListener('click', async () => {
              try {
                const secret = document.getElementById('secret').value;
                if (!secret) throw new Error('Enter secret value first.');
                if (!navigator.credentials || !navigator.credentials.get) {
                  throw new Error('WebAuthn navigator.credentials.get is unavailable.');
                }
                const assertion = await navigator.credentials.get({
                  publicKey: {
                    challenge: b64urlToBytes(cfg.challenge),
                    rpId: cfg.rpID,
                    userVerification: 'required',
                    timeout: 60000
                  }
                });
                const encryptedPayload = await encryptPayload({ secret });
                const res = await fetch(cfg.basePath + '/passkey/verify', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({
                    csrf: cfg.csrf,
                    credentialID: bytesToB64url(assertion.rawId),
                    authenticatorData: bytesToB64url(assertion.response.authenticatorData),
                    clientDataJSON: bytesToB64url(assertion.response.clientDataJSON),
                    signature: bytesToB64url(assertion.response.signature),
                    encryptedPayload
                  })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Verification failed');
                document.getElementById('secret').value = '';
                setStatus('Approved & sealed for ' + data.key + ' (' + data.masked + '). You can close this page.');
              } catch (err) {
                setStatus('Passkey verification error: ' + err.message);
              }
            });

            const btnPwd = document.getElementById('btn-password');
            if (btnPwd) {
              btnPwd.addEventListener('click', async () => {
                try {
                  const secret = document.getElementById('secret').value;
                  const password = document.getElementById('mac-password').value;
                  if (!secret || !password) throw new Error('Enter both secret value and macOS password.');
                  const encryptedPayload = await encryptPayload({ password, secret });
                  const res = await fetch(cfg.basePath + '/password/verify', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ csrf: cfg.csrf, encryptedPayload })
                  });
                  const data = await res.json();
                  if (!res.ok) throw new Error(data.error || 'Password verification failed');
                  document.getElementById('secret').value = '';
                  document.getElementById('mac-password').value = '';
                  setStatus('Approved & sealed for ' + data.key + ' (' + data.masked + '). You can close this page.');
                } catch (err) {
                  setStatus('Password fallback error: ' + err.message);
                }
              });
            }
          </script>
        </body>
        </html>
        """
        return .html(200, "OK", html, cspNonce: nonce)
    }

    // MARK: - Helpers

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func base64URLDecode(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: base64)
    }

    private static func escapeHTML(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }
}
#endif

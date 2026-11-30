import Foundation
import KcSecretCore
import Testing

@Suite("Remote Owner Verification & Out-of-Band Handoff")
struct RemoteHandoffTests {
    @Test("TOTP matches RFC 6238 SHA-1 test vector, verifies skew, and blocks step replay")
    func totpVerificationAndReplayProtection() throws {
        // RFC 6238 ASCII seed "12345678901234567890"
        let seed = Data("12345678901234567890".utf8)
        let encoded = TOTPAuth.base32Encode(seed)
        #expect(encoded == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        #expect(try TOTPAuth.base32Decode(encoded) == seed)

        // At t = 59s (step 1), RFC 6238 8-digit SHA-1 vector is 94287082 -> 6-digit is 287082
        let t59 = Date(timeIntervalSince1970: 59)
        let code59 = TOTPAuth.code(for: seed, at: t59)
        #expect(code59 == "287082")

        let matchedStep = TOTPAuth.verify(code: code59, secret: seed, at: t59)
        #expect(matchedStep == 1)

        // Replaying the same used step must be rejected
        #expect(TOTPAuth.verify(code: code59, secret: seed, at: t59, usedSteps: [1]) == nil)

        // Wrong code must fail
        #expect(TOTPAuth.verify(code: "000000", secret: seed, at: t59) == nil)
        #expect(TOTPAuth.verify(code: "abcdef", secret: seed, at: t59) == nil)
    }

    @Test("PublicURLValidator allows HTTPS and loopback HTTP, rejects external plaintext HTTP")
    func publicURLValidation() throws {
        #expect(try PublicURLValidator.validateAndNormalize("https://mac.example.ts.net/") == "https://mac.example.ts.net")
        #expect(try PublicURLValidator.validateAndNormalize("http://127.0.0.1:8080/") == "http://127.0.0.1:8080")
        #expect(try PublicURLValidator.validateAndNormalize("http://localhost:8080") == "http://localhost:8080")

        #expect(throws: RemoteHandoffError.insecurePublicURL("http://example.com")) {
            _ = try PublicURLValidator.validateAndNormalize("http://example.com")
        }
        #expect(throws: RemoteHandoffError.insecurePublicURL("http://192.168.1.10:8080")) {
            _ = try PublicURLValidator.validateAndNormalize("http://192.168.1.10:8080")
        }
    }

    @Test("RemoteHandoffSession enforces token path, CSRF, TOTP, cross-site block, single-use, and burn")
    func sessionStateMachine() throws {
        let seed = Data("12345678901234567890".utf8)
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let validCode = TOTPAuth.code(for: seed, at: now)
        let dummySecret = "DUMMY_REMOTE_SECRET_VALUE_123456"

        let session = RemoteHandoffSession(
            keyName: "REMOTE_TOKEN",
            reason: "Unit test handoff",
            secretPolicy: SecretPolicy(expiresAt: nil, oneTime: true),
            sessionToken: "tok_secret_path_abc123",
            csrfToken: "csrf_token_xyz789",
            expiresAt: now.addingTimeInterval(300),
            maxFailedAttempts: 3
        )

        // 1. Unknown path -> 404
        let notFound = session.handle(
            request: HTTPRequest(method: "GET", path: "/s/wrong"),
            totpSecret: seed,
            now: now,
            onVerifiedSecret: { _ in }
        )
        #expect(notFound.statusCode == 404)

        // 2. Valid GET -> 200 HTML form with security headers and CSRF
        let getResp = session.handle(
            request: HTTPRequest(method: "GET", path: "/s/tok_secret_path_abc123"),
            totpSecret: seed,
            now: now,
            onVerifiedSecret: { _ in }
        )
        #expect(getResp.statusCode == 200)
        let wire = String(decoding: getResp.serialize(), as: UTF8.self)
        #expect(wire.contains("Cache-Control: no-store"))
        #expect(wire.contains("X-Frame-Options: DENY"))
        #expect(wire.contains("csrf_token_xyz789"))

        // 3. Cross-site POST -> 403 blocked
        let crossSite = session.handle(
            request: HTTPRequest(
                method: "POST",
                path: "/s/tok_secret_path_abc123",
                headers: [
                    "content-type": "application/x-www-form-urlencoded",
                    "sec-fetch-site": "cross-site",
                ],
                body: Data("csrf=csrf_token_xyz789&code=\(validCode)&secret=\(dummySecret)".utf8)
            ),
            totpSecret: seed,
            now: now,
            onVerifiedSecret: { _ in }
        )
        #expect(crossSite.statusCode == 403)

        // 4. Invalid TOTP -> 403
        let badCode = session.handle(
            request: HTTPRequest(
                method: "POST",
                path: "/s/tok_secret_path_abc123",
                headers: ["content-type": "application/x-www-form-urlencoded"],
                body: Data("csrf=csrf_token_xyz789&code=000000&secret=\(dummySecret)".utf8)
            ),
            totpSecret: seed,
            now: now,
            onVerifiedSecret: { _ in }
        )
        #expect(badCode.statusCode == 403)
        #expect(session.failedAttempts == 1)

        // 5. Valid POST -> 200, stores secret, never echoes raw secret, closes session
        var captured: String?
        let okResp = session.handle(
            request: HTTPRequest(
                method: "POST",
                path: "/s/tok_secret_path_abc123",
                headers: ["content-type": "application/x-www-form-urlencoded"],
                body: Data("csrf=csrf_token_xyz789&code=\(validCode)&secret=\(dummySecret)".utf8)
            ),
            totpSecret: seed,
            now: now,
            onVerifiedSecret: { captured = $0 }
        )
        #expect(okResp.statusCode == 200)
        #expect(captured == dummySecret)
        let okBody = String(decoding: okResp.body, as: UTF8.self)
        #expect(!okBody.contains(dummySecret))
        #expect(okBody.contains("DUMM...3456"))

        // 6. Reuse after completion -> 410 Gone
        let reuse = session.handle(
            request: HTTPRequest(
                method: "POST",
                path: "/s/tok_secret_path_abc123",
                headers: ["content-type": "application/x-www-form-urlencoded"],
                body: Data("csrf=csrf_token_xyz789&code=\(validCode)&secret=another".utf8)
            ),
            totpSecret: seed,
            now: now,
            onVerifiedSecret: { _ in }
        )
        #expect(reuse.statusCode == 410)
    }

    @Test("RemoteHandoffSession burns after maxFailedAttempts and expires after TTL")
    func sessionBurnAndExpiry() {
        let seed = Data("12345678901234567890".utf8)
        let now = Date(timeIntervalSince1970: 1_700_000_000)

        let burnSession = RemoteHandoffSession(
            keyName: "BURN_KEY",
            sessionToken: "tok_burn",
            csrfToken: "csrf_burn",
            expiresAt: now.addingTimeInterval(300),
            maxFailedAttempts: 2
        )

        for _ in 0..<2 {
            let resp = burnSession.handle(
                request: HTTPRequest(
                    method: "POST",
                    path: "/s/tok_burn",
                    headers: ["content-type": "application/x-www-form-urlencoded"],
                    body: Data("csrf=csrf_burn&code=999999&secret=dummy".utf8)
                ),
                totpSecret: seed,
                now: now,
                onVerifiedSecret: { _ in }
            )
            #expect(resp.statusCode == 403)
        }
        #expect(burnSession.state == .burned)

        // Subsequent valid attempt on burned session -> 410 Gone
        let validCode = TOTPAuth.code(for: seed, at: now)
        let afterBurn = burnSession.handle(
            request: HTTPRequest(
                method: "POST",
                path: "/s/tok_burn",
                headers: ["content-type": "application/x-www-form-urlencoded"],
                body: Data("csrf=csrf_burn&code=\(validCode)&secret=dummy".utf8)
            ),
            totpSecret: seed,
            now: now,
            onVerifiedSecret: { _ in }
        )
        #expect(afterBurn.statusCode == 410)

        // Expired session -> 410 Gone
        let expiredSession = RemoteHandoffSession(
            keyName: "EXP_KEY",
            sessionToken: "tok_exp",
            csrfToken: "csrf_exp",
            expiresAt: now.addingTimeInterval(10)
        )
        let expiredResp = expiredSession.handle(
            request: HTTPRequest(method: "GET", path: "/s/tok_exp"),
            totpSecret: seed,
            now: now.addingTimeInterval(11),
            onVerifiedSecret: { _ in }
        )
        #expect(expiredResp.statusCode == 410)
        #expect(expiredSession.state == .expired)
    }

    @Test("AppRunner enforces TTY-only auth init and runs remote-request without exposing secret")
    func appRunnerAuthAndRemoteRequest() throws {
        let store = InMemorySecretStore()
        let authStore = InMemoryOwnerAuthStore()
        let output = CapturedOutput()
        let dummySecret = "DUMMY_MOBILE_SECRET_TOKEN_778899"

        // Non-TTY auth init is blocked
        let nonTTYRunner = AppRunner(
            store: store,
            authStore: authStore,
            input: MockSecretInput(isStdinTTY: false),
            remoteHandoff: MockRemoteHandoffRunner(simulatedSecret: dummySecret),
            output: output
        )
        #expect(nonTTYRunner.run(arguments: ["auth", "init"]) == 1)
        #expect(try !authStore.hasTOTPSeed())

        // remote-request fails when owner auth is not configured
        #expect(nonTTYRunner.run(arguments: ["remote-request", "MOBILE_KEY"]) == 1)
        #expect(output.stderr.contains("kc-secret auth init"))

        // TTY auth init succeeds and outputs otpauth URI
        let ttyOutput = CapturedOutput()
        let ttyRunner = AppRunner(
            store: store,
            authStore: authStore,
            input: MockSecretInput(isStdinTTY: true),
            remoteHandoff: MockRemoteHandoffRunner(simulatedSecret: dummySecret),
            output: ttyOutput
        )
        #expect(ttyRunner.run(arguments: ["auth", "init", "--label", "test-host"]) == 0)
        #expect(try authStore.hasTOTPSeed())
        #expect(ttyOutput.stdout.contains("otpauth://totp/kc-secret:test-host"))

        // remote-request with --json stores secret and prints ONLY metadata (never raw secret)
        let remoteOutput = CapturedOutput()
        let remoteRunner = AppRunner(
            store: store,
            authStore: authStore,
            input: MockSecretInput(isStdinTTY: false),
            remoteHandoff: MockRemoteHandoffRunner(simulatedSecret: dummySecret),
            output: remoteOutput
        )
        let code = remoteRunner.run(arguments: [
            "remote-request",
            "MOBILE_KEY",
            "--public-url", "https://host.example.ts.net",
            "--once",
            "--json",
        ])
        #expect(code == 0)
        #expect(try store.get(name: "MOBILE_KEY") == dummySecret)
        #expect(remoteOutput.stdout.contains("\"event\":\"ready\""))
        #expect(remoteOutput.stdout.contains("\"verified_by\":\"totp\""))
        #expect(remoteOutput.stdout.contains("\"masked\":\"DUMM...8899\""))
        #expect(!remoteOutput.stdout.contains(dummySecret))
        #expect(!remoteOutput.stderr.contains(dummySecret))
    }

    private final class LockedBox<T: Sendable>: @unchecked Sendable {
        private let lock = NSLock()
        private var value: T

        init(_ initial: T) {
            self.value = initial
        }

        func set(_ newValue: T) {
            lock.withLock { value = newValue }
        }

        func get() -> T {
            lock.withLock { value }
        }
    }

    @Test("LoopbackRemoteHandoffRunner completes a real end-to-end loopback TOTP submission")
    func realLoopbackEndToEnd() async throws {
        let seed = Data("12345678901234567890".utf8)
        let dummySecret = "DUMMY_LOOPBACK_END_TO_END_SECRET_999"
        let runner = LoopbackRemoteHandoffRunner()
        let storedSecret = LockedBox<String?>(nil)

        let readyStream = AsyncStream<String>.makeStream()
        let serverTask = Task.detached { () throws -> RemoteHandoffOutcome in
            try runner.runSession(
                keyName: "LOOPBACK_KEY",
                reason: "End-to-end loopback test",
                secretPolicy: .persistent,
                totpSecret: seed,
                timeoutSeconds: 10,
                port: 0,
                publicURL: nil,
                tunnelMode: .none,
                onReady: { info in
                    readyStream.continuation.yield(info.url)
                    readyStream.continuation.finish()
                },
                onVerifiedSecret: { secret in
                    storedSecret.set(secret)
                }
            )
        }

        var iterator = readyStream.stream.makeAsyncIterator()
        let urlString = try #require(await iterator.next())
        let url = try #require(URL(string: urlString))
        let config = URLSessionConfiguration.ephemeral
        let urlSession = URLSession(configuration: config)

        // GET form and extract hidden CSRF token
        let (getData, getResponse) = try await urlSession.data(from: url)
        let httpGet = try #require(getResponse as? HTTPURLResponse)
        #expect(httpGet.statusCode == 200)
        let html = String(decoding: getData, as: UTF8.self)
        let csrfRegex = try NSRegularExpression(pattern: #"name="csrf" value="([^"]+)""#)
        let match = try #require(csrfRegex.firstMatch(in: html, range: NSRange(html.startIndex..., in: html)))
        let csrfRange = try #require(Range(match.range(at: 1), in: html))
        let csrf = String(html[csrfRange])

        // POST with valid TOTP code + CSRF + dummy secret
        let totpCode = TOTPAuth.code(for: seed, at: Date())
        var postReq = URLRequest(url: url)
        postReq.httpMethod = "POST"
        postReq.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        postReq.httpBody = Data("csrf=\(csrf)&code=\(totpCode)&secret=\(dummySecret)".utf8)

        let (postData, postResponse) = try await urlSession.data(for: postReq)
        let httpPost = try #require(postResponse as? HTTPURLResponse)
        #expect(httpPost.statusCode == 200)
        let postBody = String(decoding: postData, as: UTF8.self)
        #expect(!postBody.contains(dummySecret))

        let outcome = try await serverTask.value
        guard case let .completed(completion) = outcome else {
            Issue.record("Expected completed outcome, got \(outcome)")
            return
        }
        #expect(completion.keyName == "LOOPBACK_KEY")
        #expect(completion.verifiedBy == "totp")
        #expect(completion.byteCount == dummySecret.utf8.count)
        #expect(storedSecret.get() == dummySecret)
    }
}

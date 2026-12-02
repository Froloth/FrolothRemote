import Darwin
import Foundation
import KcSecretCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Testing

/// Minimal single-process loopback HTTP/1.1 test server using POSIX sockets.
private final class LoopbackMockHTTPServer: @unchecked Sendable {
    struct ReceivedRequest: Sendable {
        let method: String
        let path: String
        let headers: [String: String]
        let body: String
    }

    struct StubResponse: Sendable {
        let statusCode: Int
        let statusText: String
        let headers: [(String, String)]
        let body: String

        init(
            statusCode: Int = 200,
            statusText: String = "OK",
            headers: [(String, String)] = [],
            body: String = ""
        ) {
            self.statusCode = statusCode
            self.statusText = statusText
            self.headers = headers
            self.body = body
        }
    }

    let port: UInt16
    private let listenFD: Int32
    private let handler: @Sendable (ReceivedRequest) -> StubResponse
    private let lock = NSLock()
    private var stopped = false
    private var requests: [ReceivedRequest] = []

    init(handler: @escaping @Sendable (ReceivedRequest) -> StubResponse) throws {
        self.handler = handler
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: "LoopbackMockHTTPServer", code: Int(errno))
        }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            close(fd)
            throw NSError(domain: "LoopbackMockHTTPServer", code: Int(errno))
        }
        guard listen(fd, 16) == 0 else {
            close(fd)
            throw NSError(domain: "LoopbackMockHTTPServer", code: Int(errno))
        }

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                _ = getsockname(fd, $0, &len)
            }
        }
        self.listenFD = fd
        self.port = UInt16(bigEndian: boundAddr.sin_port)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
    }

    deinit {
        stop()
    }

    func stop() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        lock.unlock()
        Darwin.shutdown(listenFD, SHUT_RDWR)
        close(listenFD)
    }

    func recordedRequests() -> [ReceivedRequest] {
        lock.lock()
        defer { lock.unlock() }
        return requests
    }

    private func acceptLoop() {
        while true {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(listenFD, $0, &clientLen)
                }
            }
            if clientFD < 0 {
                break
            }
            handleClient(clientFD)
            close(clientFD)
        }
    }

    private func handleClient(_ fd: Int32) {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        var headerEndIndex: Int?
        var expectedBodyLength = 0

        while true {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { break }
            buffer.append(chunk, count: n)

            if headerEndIndex == nil, let range = buffer.range(of: Data("\r\n\r\n".utf8)) {
                headerEndIndex = range.upperBound
                let headerText = String(decoding: buffer[..<range.lowerBound], as: UTF8.self)
                for line in headerText.components(separatedBy: "\r\n").dropFirst() {
                    if let colon = line.firstIndex(of: ":") {
                        let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        if key == "content-length", let length = Int(val) {
                            expectedBodyLength = length
                        }
                    }
                }
            }
            if let end = headerEndIndex, buffer.count >= end + expectedBodyLength {
                break
            }
        }

        guard let end = headerEndIndex else { return }
        let headerText = String(decoding: buffer[..<(end - 4)], as: UTF8.self)
        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0])
        let path = String(parts[1])

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[key] = val
            }
        }
        let bodyData = buffer[end..<min(buffer.count, end + expectedBodyLength)]
        let req = ReceivedRequest(
            method: method,
            path: path,
            headers: headers,
            body: String(decoding: bodyData, as: UTF8.self)
        )
        lock.lock()
        requests.append(req)
        lock.unlock()

        let resp = handler(req)
        let bodyBytes = Data(resp.body.utf8)
        var rawResponse = "HTTP/1.1 \(resp.statusCode) \(resp.statusText)\r\n"
        rawResponse += "Content-Length: \(bodyBytes.count)\r\n"
        rawResponse += "Connection: close\r\n"
        for (name, value) in resp.headers {
            rawResponse += "\(name): \(value)\r\n"
        }
        rawResponse += "\r\n"
        var responseData = Data(rawResponse.utf8)
        responseData.append(bodyBytes)
        responseData.withUnsafeBytes { ptr in
            if let base = ptr.baseAddress {
                _ = write(fd, base, responseData.count)
            }
        }
    }
}

private final class RecordingAuthorizer: ApprovalAuthorizer, @unchecked Sendable {
    var recordedRequests: [ApprovalRequest] = []
    var decision: ApprovalDecision

    init(decision: ApprovalDecision = .approved(
        method: .remoteIOSDeviceKey,
        cacheEligible: false,
        grantedAt: Date(),
        deviceName: "Owner iPhone"
    )) {
        self.decision = decision
    }

    func authorize(_ request: ApprovalRequest) throws -> ApprovalDecision {
        recordedRequests.append(request)
        return decision
    }
}

@Suite("Domain-Bound Web Delivery (web-login / web-request)")
struct WebDeliveryTests {
    @Test("CLIParser parses web-login, web-request, and --domain/--username metadata flags")
    func parsesWebCommands() throws {
        let loginCmd = try CLIParser.parse([
            "web-login",
            "--domain", "news.hada.io",
            "--key", "GEEKNEWS_PASSWORD",
            "--login-url", "https://news.hada.io/auth/gn_login",
            "--user-field", "userid",
            "--pass-field", "password",
            "--username", "oozoofrog",
            "--extra", "remember=on",
            "--session", "GEEKNEWS_SESSION",
            "--dry-run",
            "--json",
        ])
        #expect(loginCmd == .webLogin(WebLoginCommand(
            domain: "news.hada.io",
            keyName: "GEEKNEWS_PASSWORD",
            loginURL: "https://news.hada.io/auth/gn_login",
            userField: "userid",
            passField: "password",
            username: "oozoofrog",
            extraFields: [WebFormField(name: "remember", value: "on")],
            sessionKey: "GEEKNEWS_SESSION",
            dryRun: true,
            jsonOutput: true
        )))

        let reqCmd = try CLIParser.parse([
            "web-request",
            "--session", "GEEKNEWS_SESSION",
            "--domain", "news.hada.io",
            "--method", "POST",
            "--url", "https://news.hada.io/write",
            "--form", "title=Hello",
            "--form", "url=https://example.com",
            "--form-file", "body=/tmp/body.txt",
            "--json",
        ])
        #expect(reqCmd == .webRequest(WebRequestCommand(
            sessionKey: "GEEKNEWS_SESSION",
            domain: "news.hada.io",
            method: "POST",
            url: "https://news.hada.io/write",
            formFields: [
                WebFormField(name: "title", value: "Hello"),
                WebFormField(name: "url", value: "https://example.com"),
            ],
            formFileFields: [
                WebFormFileField(name: "body", filePath: "/tmp/body.txt"),
            ],
            jsonOutput: true
        )))

        let setCmd = try CLIParser.parse([
            "set", "GEEKNEWS_PASSWORD", "--gui", "--domain", "news.hada.io", "--username", "oozoofrog",
        ])
        #expect(setCmd == .set(
            keyName: "GEEKNEWS_PASSWORD",
            useGUI: true,
            ttlSeconds: nil,
            oneTime: false,
            domain: "news.hada.io",
            username: "oozoofrog"
        ))
    }

    @Test("Rejects non-HTTPS, cross-domain URLs, userinfo URLs, and bound-domain mismatches with exit 2")
    func enforcesStrictDomainAndHTTPSBoundary() throws {
        let store = InMemorySecretStore()
        try store.set(
            name: "GEEKNEWS_PASSWORD",
            secret: "super-secret-pass-999",
            policy: .persistent,
            domain: "news.hada.io",
            username: "oozoofrog"
        )
        let output = CapturedOutput()
        let runner = AppRunner(store: store, output: output)

        // 1. Plaintext HTTP rejected (exit 2)
        let httpCode = runner.run(arguments: [
            "web-login",
            "--domain", "news.hada.io",
            "--key", "GEEKNEWS_PASSWORD",
            "--login-url", "http://news.hada.io/auth/gn_login",
            "--session", "GEEKNEWS_SESSION",
            "--json",
        ])
        #expect(httpCode == 2)
        #expect(output.stdout.contains("domain_mismatch"))

        // 2. Target URL host mismatch (SSRF / cross-domain) rejected (exit 2)
        output.stdoutLines.removeAll()
        let ssrfCode = runner.run(arguments: [
            "web-login",
            "--domain", "news.hada.io",
            "--key", "GEEKNEWS_PASSWORD",
            "--login-url", "https://evil.example.com/steal",
            "--session", "GEEKNEWS_SESSION",
            "--json",
        ])
        #expect(ssrfCode == 2)
        #expect(output.stdout.contains("domain_mismatch"))

        // 3. Vault key bound to news.hada.io cannot be used with another domain (exit 2)
        output.stdoutLines.removeAll()
        let boundCode = runner.run(arguments: [
            "web-login",
            "--domain", "other.example.com",
            "--key", "GEEKNEWS_PASSWORD",
            "--login-url", "https://other.example.com/login",
            "--session", "OTHER_SESSION",
            "--json",
        ])
        #expect(boundCode == 2)
        #expect(output.stdout.contains("domain_mismatch"))

        // 4. Userinfo URL trick rejected (exit 2)
        #expect(throws: WebDomainError.userInfoNotAllowed) {
            _ = try WebDomainPolicy.validateTargetURL(
                "https://news.hada.io@evil.example.com/login",
                expectedDomain: "news.hada.io"
            )
        }

        // Password must never have been read or leaked
        #expect(store.getCallCount == 0)
        #expect(!output.stdout.contains("super-secret-pass-999"))
        #expect(!output.stderr.contains("super-secret-pass-999"))
    }

    @Test("E2E loopback web-login -> encrypted Vault session -> web-request with real-time [REDACTED] masking")
    func endToEndLoopbackWebLoginAndRequest() throws {
        let secretPassword = "gn-top-secret-password-884422"
        let secretSessionCookie = "gn_sess_token_9f8e7d6c5b4a3210"

        let server = try LoopbackMockHTTPServer { req in
            switch (req.method, req.path) {
            case ("POST", "/auth/gn_login"):
                guard req.body.contains("userid=oozoofrog"),
                      req.body.contains("password=\(secretPassword)"),
                      req.body.contains("remember=on") else {
                    return .init(statusCode: 401, statusText: "Unauthorized", body: "Invalid credentials")
                }
                return .init(
                    statusCode: 302,
                    statusText: "Found",
                    headers: [
                        ("Set-Cookie", "gn_session=\(secretSessionCookie); Path=/; HttpOnly"),
                        ("Location", "/dashboard"),
                    ],
                    body: ""
                )
            case ("GET", "/dashboard"):
                return .init(statusCode: 200, body: "<html><body>Welcome oozoofrog</body></html>")
            case ("POST", "/write"):
                guard let cookie = req.headers["cookie"], cookie.contains("gn_session=\(secretSessionCookie)") else {
                    return .init(statusCode: 401, statusText: "Unauthorized", body: "Login required")
                }
                // Intentionally echo the cookie value in both a header and body to test real-time [REDACTED] masking!
                return .init(
                    statusCode: 200,
                    headers: [
                        ("Content-Type", "application/json"),
                        ("X-Debug-Cookie-Echo", secretSessionCookie),
                    ],
                    body: "{\"created\":true,\"echo\":\"\(secretSessionCookie)\",\"received_body\":\"\(req.body)\"}"
                )
            default:
                return .init(statusCode: 404, statusText: "Not Found", body: "Not Found")
            }
        }
        defer { server.stop() }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("kc-secret-web-e2e-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let vaultURL = tempDir.appendingPathComponent("vault.v2.json")
        let bodyFileURL = tempDir.appendingPathComponent("body.txt")
        try "Hello GeekNews from kc-secret!".write(to: bodyFileURL, atomically: true, encoding: .utf8)

        let vault = EncryptedVaultStore(vaultURL: vaultURL, masterKeyStore: InMemoryMasterKeyStore())
        try vault.set(
            name: "GEEKNEWS_PASSWORD",
            secret: secretPassword,
            policy: .persistent,
            domain: "127.0.0.1",
            username: "oozoofrog"
        )

        let authorizer = RecordingAuthorizer()
        let loginOut = CapturedOutput()
        let runner = AppRunner(store: vault, output: loginOut, authorizer: authorizer)

        // Step 1: web-login
        let loginExit = runner.run(arguments: [
            "web-login",
            "--domain", "127.0.0.1",
            "--key", "GEEKNEWS_PASSWORD",
            "--login-url", "http://127.0.0.1:\(server.port)/auth/gn_login",
            "--user-field", "userid",
            "--pass-field", "password",
            "--extra", "remember=on",
            "--session", "GEEKNEWS_SESSION",
            "--reason", "Log in to GeekNews",
            "--allow-insecure-loopback",
            "--json",
        ])
        #expect(loginExit == 0)
        #expect(!loginOut.stdout.contains(secretPassword))
        #expect(!loginOut.stderr.contains(secretPassword))
        #expect(!loginOut.stdout.contains(secretSessionCookie))
        #expect(!loginOut.stderr.contains(secretSessionCookie))

        let loginJSON = try #require(
            JSONSerialization.jsonObject(with: Data(loginOut.stdout.utf8)) as? [String: Any]
        )
        #expect(loginJSON["ok"] as? Bool == true)
        #expect(loginJSON["domain"] as? String == "127.0.0.1")
        #expect(loginJSON["session"] as? String == "GEEKNEWS_SESSION")
        #expect(loginJSON["cookie_count"] as? Int == 1)

        // Verify approval request carried action, domain, and reason for Face ID UI
        #expect(authorizer.recordedRequests.count == 1)
        #expect(authorizer.recordedRequests[0].action == "web-login")
        #expect(authorizer.recordedRequests[0].domain == "127.0.0.1")
        #expect(authorizer.recordedRequests[0].reason == "Log in to GeekNews")

        // Verify on-disk vault file is encrypted (contains neither password nor cookie)
        let rawVaultDiskText = try String(contentsOf: vaultURL, encoding: .utf8)
        #expect(!rawVaultDiskText.contains(secretPassword))
        #expect(!rawVaultDiskText.contains(secretSessionCookie))

        // Step 2: web-request using the stored encrypted session
        let reqOut = CapturedOutput()
        let reqRunner = AppRunner(store: vault, output: reqOut, authorizer: authorizer)
        let reqExit = reqRunner.run(arguments: [
            "web-request",
            "--session", "GEEKNEWS_SESSION",
            "--domain", "127.0.0.1",
            "--method", "POST",
            "--url", "http://127.0.0.1:\(server.port)/write",
            "--form", "title=My Post",
            "--form-file", "body=\(bodyFileURL.path)",
            "--reason", "Submit article to GeekNews",
            "--allow-insecure-loopback",
            "--json",
        ])
        #expect(reqExit == 0)
        #expect(!reqOut.stdout.contains(secretSessionCookie))
        #expect(!reqOut.stderr.contains(secretSessionCookie))
        #expect(!reqOut.stdout.contains(secretPassword))

        let reqJSON = try #require(
            JSONSerialization.jsonObject(with: Data(reqOut.stdout.utf8)) as? [String: Any]
        )
        #expect(reqJSON["ok"] as? Bool == true)
        #expect(reqJSON["status"] as? Int == 200)
        let bodySummary = try #require(reqJSON["body_summary"] as? String)
        #expect(bodySummary.contains("[REDACTED]"))
        #expect(bodySummary.contains("Hello+GeekNews") || bodySummary.contains("Hello%20GeekNews"))

        let headers = try #require(reqJSON["headers"] as? [String: String])
        let echoedHeader = headers.first { $0.key.caseInsensitiveCompare("X-Debug-Cookie-Echo") == .orderedSame }?.value
        #expect(echoedHeader == "[REDACTED]")

        // Verify second approval request carried web-request metadata
        #expect(authorizer.recordedRequests.count == 2)
        #expect(authorizer.recordedRequests[1].action == "web-request")
        #expect(authorizer.recordedRequests[1].domain == "127.0.0.1")
        #expect(authorizer.recordedRequests[1].reason == "Submit article to GeekNews")
    }

    @Test("Immediately aborts with captcha_required when CAPTCHA/anti-bot challenge is detected")
    func abortsImmediatelyOnCaptcha() throws {
        let server = try LoopbackMockHTTPServer { _ in
            .init(
                statusCode: 200,
                headers: [("Set-Cookie", "cf_clearance=should_not_save; Path=/")],
                body: "<html><body><div class=\"cf-turnstile\">Please verify you are human</div></body></html>"
            )
        }
        defer { server.stop() }

        let store = InMemorySecretStore()
        try store.set(
            name: "SITE_PASSWORD",
            secret: "my-password-1234",
            policy: .persistent,
            domain: "127.0.0.1",
            username: "tester"
        )
        let output = CapturedOutput()
        let runner = AppRunner(store: store, output: output, authorizer: RecordingAuthorizer())

        let code = runner.run(arguments: [
            "web-login",
            "--domain", "127.0.0.1",
            "--key", "SITE_PASSWORD",
            "--login-url", "http://127.0.0.1:\(server.port)/login",
            "--session", "SITE_SESSION",
            "--allow-insecure-loopback",
            "--json",
        ])
        #expect(code == 1)
        let json = try #require(JSONSerialization.jsonObject(with: Data(output.stdout.utf8)) as? [String: Any])
        #expect(json["ok"] as? Bool == false)
        #expect(json["error"] as? String == "captcha_required")
        // Session must NOT be stored when CAPTCHA is encountered
        #expect(try store.metadata(name: "SITE_SESSION") == nil)
    }

    @Test("Blocks cross-domain redirects with exit 2 and detects expired sessions")
    func blocksCrossDomainRedirectAndExpiredSession() throws {
        let server = try LoopbackMockHTTPServer { req in
            if req.path == "/evil-redirect" {
                return .init(
                    statusCode: 302,
                    statusText: "Found",
                    headers: [("Location", "https://evil.example.com/steal")],
                    body: ""
                )
            }
            return .init(statusCode: 401, statusText: "Unauthorized", body: "Session expired, please log in")
        }
        defer { server.stop() }

        let store = InMemorySecretStore()
        try store.set(
            name: "SITE_PASS",
            secret: "pass-1234567890",
            policy: .persistent,
            domain: "127.0.0.1",
            username: "tester"
        )
        let session = WebSessionPayload(
            domain: "127.0.0.1",
            username: "tester",
            cookies: [WebSessionCookie(name: "sid", value: "expired_cookie_val", domain: "127.0.0.1")]
        )
        try store.set(
            name: "SITE_SESS",
            secret: try session.encodeToJSONString(),
            policy: .persistent,
            domain: "127.0.0.1",
            username: "tester"
        )

        // 1. Cross-domain redirect blocked with exit 2
        let redirectOut = CapturedOutput()
        let runner1 = AppRunner(store: store, output: redirectOut, authorizer: RecordingAuthorizer())
        let redirectCode = runner1.run(arguments: [
            "web-login",
            "--domain", "127.0.0.1",
            "--key", "SITE_PASS",
            "--login-url", "http://127.0.0.1:\(server.port)/evil-redirect",
            "--session", "NEW_SESS",
            "--allow-insecure-loopback",
            "--json",
        ])
        #expect(redirectCode == 2)
        #expect(redirectOut.stdout.contains("domain_mismatch"))

        // 2. Expired session returns session_expired
        let expiredOut = CapturedOutput()
        let runner2 = AppRunner(store: store, output: expiredOut, authorizer: RecordingAuthorizer())
        let expiredCode = runner2.run(arguments: [
            "web-request",
            "--session", "SITE_SESS",
            "--domain", "127.0.0.1",
            "--url", "http://127.0.0.1:\(server.port)/protected",
            "--allow-insecure-loopback",
            "--json",
        ])
        #expect(expiredCode == 1)
        #expect(expiredOut.stdout.contains("session_expired"))
        #expect(!expiredOut.stdout.contains("expired_cookie_val"))

        // 3. Dry-run succeeds without decrypting
        let initialGets = store.getCallCount
        let dryOut = CapturedOutput()
        let runner3 = AppRunner(store: store, output: dryOut)
        let dryCode = runner3.run(arguments: [
            "web-request",
            "--session", "SITE_SESS",
            "--domain", "127.0.0.1",
            "--url", "http://127.0.0.1:\(server.port)/protected",
            "--allow-insecure-loopback",
            "--dry-run",
            "--json",
        ])
        #expect(dryCode == 0)
        #expect(dryOut.stdout.contains("\"dry_run\":true"))
        #expect(store.getCallCount == initialGets)
    }

    @Test("Suggests valid Vault key names for iOS iCloud Passwords AutoFill registration")
    func suggestsValidKeyNamesForDomains() {
        #expect(WebDomainPolicy.suggestedPasswordKeyName(for: "news.hada.io") == "NEWS_HADA_IO_PASSWORD")
        #expect(WebDomainPolicy.suggestedPasswordKeyName(for: "https://github.com/login") == "GITHUB_COM_PASSWORD")
        #expect(KeyNameValidator.isValid(WebDomainPolicy.suggestedPasswordKeyName(for: "news.hada.io")))
        #expect(KeyNameValidator.isValid(WebDomainPolicy.suggestedPasswordKeyName(for: "127.0.0.1")))
    }
}

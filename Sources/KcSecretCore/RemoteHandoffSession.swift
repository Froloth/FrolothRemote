import Foundation

public struct HTTPRequest: Equatable, Sendable {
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

public struct HTTPResponse: Equatable, Sendable {
    public let statusCode: Int
    public let reasonPhrase: String
    public let contentType: String
    public let body: Data

    public init(statusCode: Int, reasonPhrase: String, contentType: String, body: Data) {
        self.statusCode = statusCode
        self.reasonPhrase = reasonPhrase
        self.contentType = contentType
        self.body = body
    }

    public static func html(_ statusCode: Int, _ reason: String, _ html: String) -> HTTPResponse {
        HTTPResponse(
            statusCode: statusCode,
            reasonPhrase: reason,
            contentType: "text/html; charset=utf-8",
            body: Data(html.utf8)
        )
    }

    public static func json(_ statusCode: Int, _ reason: String, _ object: [String: Any]) -> HTTPResponse {
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
        return HTTPResponse(
            statusCode: statusCode,
            reasonPhrase: reason,
            contentType: "application/json; charset=utf-8",
            body: data
        )
    }

    public func serialize() -> Data {
        var headerText = "HTTP/1.1 \(statusCode) \(reasonPhrase)\r\n"
        headerText += "Content-Type: \(contentType)\r\n"
        headerText += "Content-Length: \(body.count)\r\n"
        headerText += "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n"
        headerText += "Pragma: no-cache\r\n"
        headerText += "Referrer-Policy: no-referrer\r\n"
        headerText += "X-Frame-Options: DENY\r\n"
        headerText += "X-Content-Type-Options: nosniff\r\n"
        headerText += "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'\r\n"
        headerText += "Connection: close\r\n\r\n"
        var result = Data(headerText.utf8)
        result.append(body)
        return result
    }
}

public enum HTTPRequestParser {
    private static let headerDelimiter = Data("\r\n\r\n".utf8)

    public static func parse(_ raw: Data) -> HTTPRequest? {
        guard let range = raw.range(of: headerDelimiter) else {
            return nil
        }
        let headerData = raw[..<range.lowerBound]
        let bodyData = Data(raw[range.upperBound...])
        guard let headerString = String(data: headerData, encoding: .utf8) else {
            return nil
        }

        let lines = headerString.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else {
            return nil
        }
        let parts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2 else {
            return nil
        }

        let method = String(parts[0]).uppercased()
        let rawTarget = String(parts[1])
        let path = rawTarget.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawTarget

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = String(line[..<colon]).trimmingCharacters(in: .whitespaces).lowercased()
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers[key] = value
        }

        return HTTPRequest(method: method, path: path, headers: headers, body: bodyData)
    }

    public static func parseFormURLEncoded(_ data: Data) -> [String: String] {
        guard let text = String(data: data, encoding: .utf8) else {
            return [:]
        }
        var result: [String: String] = [:]
        for pair in text.split(separator: "&", omittingEmptySubsequences: true) {
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let rawKey = kv.first else { continue }
            let rawValue = kv.count > 1 ? kv[1] : ""
            let key = percentDecodeFormComponent(String(rawKey))
            let value = percentDecodeFormComponent(String(rawValue))
            result[key] = value
        }
        return result
    }

    private static func percentDecodeFormComponent(_ input: String) -> String {
        let withSpaces = input.replacingOccurrences(of: "+", with: " ")
        return withSpaces.removingPercentEncoding ?? withSpaces
    }
}

public struct RemoteHandoffCompletion: Equatable, Sendable {
    public let keyName: String
    public let maskedPreview: String
    public let byteCount: Int
    public let verifiedBy: String
    public let policy: SecretPolicy

    public init(
        keyName: String,
        maskedPreview: String,
        byteCount: Int,
        verifiedBy: String,
        policy: SecretPolicy
    ) {
        self.keyName = keyName
        self.maskedPreview = maskedPreview
        self.byteCount = byteCount
        self.verifiedBy = verifiedBy
        self.policy = policy
    }
}

/// Pure, socket-free state machine for a single-use, TOTP-authenticated remote secret handoff.
public final class RemoteHandoffSession {
    public enum State: Equatable, Sendable {
        case active
        case completed(RemoteHandoffCompletion)
        case burned
        case expired
    }

    public let keyName: String
    public let reason: String?
    public let secretPolicy: SecretPolicy
    public let sessionToken: String
    public let csrfToken: String
    public let expiresAt: Date
    public let maxFailedAttempts: Int

    public private(set) var failedAttempts: Int = 0
    public private(set) var usedTOTPSteps: Set<Int64> = []
    public private(set) var state: State = .active

    public var expectedPath: String {
        "/s/\(sessionToken)"
    }

    public init(
        keyName: String,
        reason: String? = nil,
        secretPolicy: SecretPolicy = .persistent,
        sessionToken: String,
        csrfToken: String,
        expiresAt: Date,
        maxFailedAttempts: Int = 5
    ) {
        self.keyName = keyName
        self.reason = reason
        self.secretPolicy = secretPolicy
        self.sessionToken = sessionToken
        self.csrfToken = csrfToken
        self.expiresAt = expiresAt
        self.maxFailedAttempts = maxFailedAttempts
    }

    public func checkExpiry(now: Date) {
        if case .active = state, now >= expiresAt {
            state = .expired
        }
    }

    public func handle(
        request: HTTPRequest,
        totpSecret: Data,
        now: Date,
        onVerifiedSecret: (String) throws -> Void
    ) -> HTTPResponse {
        checkExpiry(now: now)

        guard TOTPAuth.constantTimeEqual(request.path, expectedPath) else {
            return .json(404, "Not Found", ["ok": false, "error": "not_found"])
        }

        switch state {
        case .completed:
            return .html(410, "Gone", Self.renderStatusHTML(
                title: "Session Already Used",
                message: "This one-time handoff link has already been completed and closed."
            ))
        case .burned:
            return .html(410, "Gone", Self.renderStatusHTML(
                title: "Session Locked",
                message: "Too many failed verification attempts. This handoff session has been permanently destroyed."
            ))
        case .expired:
            return .html(410, "Gone", Self.renderStatusHTML(
                title: "Session Expired",
                message: "This one-time handoff link has expired. Request a new link from your terminal."
            ))
        case .active:
            break
        }

        switch request.method {
        case "GET":
            let remaining = max(0, Int(expiresAt.timeIntervalSince(now)))
            return .html(200, "OK", Self.renderFormHTML(
                keyName: keyName,
                reason: reason,
                csrfToken: csrfToken,
                remainingSeconds: remaining,
                errorMessage: nil
            ))

        case "POST":
            return handlePost(
                request: request,
                totpSecret: totpSecret,
                now: now,
                onVerifiedSecret: onVerifiedSecret
            )

        default:
            return .json(405, "Method Not Allowed", ["ok": false, "error": "method_not_allowed"])
        }
    }

    private func handlePost(
        request: HTTPRequest,
        totpSecret: Data,
        now: Date,
        onVerifiedSecret: (String) throws -> Void
    ) -> HTTPResponse {
        if let fetchSite = request.header("sec-fetch-site")?.lowercased(),
           fetchSite == "cross-site" {
            return .json(403, "Forbidden", ["ok": false, "error": "cross_site_blocked"])
        }

        let contentType = (request.header("content-type") ?? "").lowercased()
        let wantsJSON = contentType.contains("application/json")
            || (request.header("accept") ?? "").lowercased().contains("application/json")

        let fields: [String: String]
        if contentType.contains("application/json") {
            guard let json = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any] else {
                return .json(400, "Bad Request", ["ok": false, "error": "invalid_json"])
            }
            var parsed: [String: String] = [:]
            for (k, v) in json {
                if let str = v as? String {
                    parsed[k] = str
                }
            }
            fields = parsed
        } else if contentType.contains("application/x-www-form-urlencoded") {
            fields = HTTPRequestParser.parseFormURLEncoded(request.body)
        } else {
            return .json(415, "Unsupported Media Type", ["ok": false, "error": "unsupported_media_type"])
        }

        let submittedCSRF = fields["csrf"] ?? ""
        guard TOTPAuth.constantTimeEqual(submittedCSRF, csrfToken) else {
            return recordFailure(
                wantsJSON: wantsJSON,
                now: now,
                code: "invalid_csrf",
                message: "Invalid or missing session token."
            )
        }

        let submittedCode = fields["code"] ?? ""
        guard let matchedStep = TOTPAuth.verify(
            code: submittedCode,
            secret: totpSecret,
            at: now,
            usedSteps: usedTOTPSteps
        ) else {
            return recordFailure(
                wantsJSON: wantsJSON,
                now: now,
                code: "invalid_totp",
                message: "Verification code is invalid or expired. Check your authenticator app and try again."
            )
        }

        let rawSecret = StandardSecretInputProvider.trimTrailingNewlines(fields["secret"] ?? "")
        guard !rawSecret.isEmpty else {
            if wantsJSON {
                return .json(400, "Bad Request", ["ok": false, "error": "empty_secret"])
            }
            let remaining = max(0, Int(expiresAt.timeIntervalSince(now)))
            return .html(400, "Bad Request", Self.renderFormHTML(
                keyName: keyName,
                reason: reason,
                csrfToken: csrfToken,
                remainingSeconds: remaining,
                errorMessage: "Secret value cannot be empty."
            ))
        }

        usedTOTPSteps.insert(matchedStep)

        do {
            try onVerifiedSecret(rawSecret)
        } catch {
            return .json(500, "Internal Server Error", ["ok": false, "error": "storage_failed"])
        }

        let completion = RemoteHandoffCompletion(
            keyName: keyName,
            maskedPreview: maskSecret(rawSecret),
            byteCount: rawSecret.utf8.count,
            verifiedBy: "totp",
            policy: secretPolicy
        )
        state = .completed(completion)

        if wantsJSON {
            return .json(200, "OK", [
                "ok": true,
                "key": completion.keyName,
                "masked": completion.maskedPreview,
                "bytes": completion.byteCount,
                "verified_by": completion.verifiedBy,
            ])
        }

        return .html(200, "OK", Self.renderStatusHTML(
            title: "Secret Saved",
            message: "Verified via TOTP and saved '\(Self.escapeHTML(keyName))' (\(Self.escapeHTML(completion.maskedPreview)), \(completion.byteCount) bytes) directly to macOS Keychain. You may close this tab."
        ))
    }

    private func recordFailure(
        wantsJSON: Bool,
        now: Date,
        code: String,
        message: String
    ) -> HTTPResponse {
        failedAttempts += 1
        if failedAttempts >= maxFailedAttempts {
            state = .burned
            if wantsJSON {
                return .json(403, "Forbidden", ["ok": false, "error": "session_burned"])
            }
            return .html(403, "Forbidden", Self.renderStatusHTML(
                title: "Session Destroyed",
                message: "Maximum failed verification attempts reached. This handoff session has been permanently closed."
            ))
        }

        let remainingAttempts = maxFailedAttempts - failedAttempts
        if wantsJSON {
            return .json(403, "Forbidden", [
                "ok": false,
                "error": code,
                "remaining_attempts": remainingAttempts,
            ])
        }

        let remaining = max(0, Int(expiresAt.timeIntervalSince(now)))
        return .html(403, "Forbidden", Self.renderFormHTML(
            keyName: keyName,
            reason: reason,
            csrfToken: csrfToken,
            remainingSeconds: remaining,
            errorMessage: "\(message) (\(remainingAttempts) attempt(s) left)"
        ))
    }

    // MARK: - Safe HTML Rendering

    private static func escapeHTML(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }

    private static func renderFormHTML(
        keyName: String,
        reason: String?,
        csrfToken: String,
        remainingSeconds: Int,
        errorMessage: String?
    ) -> String {
        let safeKey = escapeHTML(keyName)
        let reasonBlock: String
        if let reason, !reason.isEmpty {
            reasonBlock = "<p class=\"reason\">\(escapeHTML(reason))</p>"
        } else {
            reasonBlock = ""
        }
        let errorBlock: String
        if let errorMessage, !errorMessage.isEmpty {
            errorBlock = "<div class=\"error\">\(escapeHTML(errorMessage))</div>"
        } else {
            errorBlock = ""
        }

        return """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>kc-secret · Secure Handoff</title>
          <style>
            :root { color-scheme: light dark; }
            body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 24px 16px; display: flex; justify-content: center; }
            main { width: 100%; max-width: 420px; border: 1px solid rgba(127,127,127,0.3); border-radius: 14px; padding: 20px; }
            h1 { font-size: 1.2rem; margin: 0 0 8px; }
            .key { font-family: ui-monospace, SFMono-Regular, monospace; font-weight: 600; }
            .meta { font-size: 0.85rem; opacity: 0.75; margin-bottom: 14px; }
            .reason { padding: 10px 12px; border-radius: 8px; background: rgba(127,127,127,0.12); font-size: 0.9rem; }
            .error { padding: 10px 12px; border-radius: 8px; background: rgba(220,38,38,0.15); color: #ef4444; font-size: 0.9rem; margin-bottom: 12px; }
            label { display: block; font-size: 0.9rem; font-weight: 600; margin: 12px 0 6px; }
            input { width: 100%; box-sizing: border-box; font-size: 1rem; padding: 11px 12px; border-radius: 8px; border: 1px solid rgba(127,127,127,0.4); }
            button { width: 100%; margin-top: 18px; padding: 12px; font-size: 1rem; font-weight: 600; border: 0; border-radius: 10px; background: #007aff; color: #fff; cursor: pointer; }
          </style>
        </head>
        <body>
          <main>
            <h1>Secure Secret Handoff</h1>
            <div class="meta">Target key: <span class="key">\(safeKey)</span> · Expires in ~\(remainingSeconds)s</div>
            \(reasonBlock)
            \(errorBlock)
            <form method="POST" autocomplete="off">
              <input type="hidden" name="csrf" value="\(escapeHTML(csrfToken))">
              <label for="code">6-digit Authenticator Code (TOTP)</label>
              <input id="code" name="code" type="text" inputmode="numeric" pattern="[0-9\\s-]{6,8}" autocomplete="one-time-code" placeholder="123456" required autofocus>
              <label for="secret">Secret Value</label>
              <input id="secret" name="secret" type="password" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="Paste or type secret" required>
              <button type="submit">Verify &amp; Save to Mac Keychain</button>
            </form>
            <p class="meta" style="margin-top:14px;">Submitted directly to your Mac Keychain. Never exposed to AI agents or chat logs.</p>
          </main>
        </body>
        </html>
        """
    }

    private static func renderStatusHTML(title: String, message: String) -> String {
        """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>kc-secret · \(escapeHTML(title))</title>
          <style>
            :root { color-scheme: light dark; }
            body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 24px 16px; display: flex; justify-content: center; }
            main { width: 100%; max-width: 420px; border: 1px solid rgba(127,127,127,0.3); border-radius: 14px; padding: 20px; }
            h1 { font-size: 1.2rem; margin: 0 0 10px; }
            p { font-size: 0.95rem; line-height: 1.5; }
          </style>
        </head>
        <body>
          <main>
            <h1>\(escapeHTML(title))</h1>
            <p>\(escapeHTML(message))</p>
          </main>
        </body>
        </html>
        """
    }
}

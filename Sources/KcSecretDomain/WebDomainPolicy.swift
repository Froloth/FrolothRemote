import Foundation

public enum WebDomainError: Error, Equatable, CustomStringConvertible, Sendable {
    case invalidDomain(String)
    case invalidURL(String)
    case insecureScheme(String)
    case userInfoNotAllowed
    case domainMismatch(expected: String, actual: String)
    case boundDomainMismatch(keyName: String, boundDomain: String, requestedDomain: String)

    public var exitCode: Int32 { 2 }

    public var description: String {
        switch self {
        case let .invalidDomain(raw):
            return "Invalid domain '\(raw)'. Expected a bare hostname such as 'news.hada.io'."
        case let .invalidURL(raw):
            return "Invalid URL '\(raw)'."
        case let .insecureScheme(scheme):
            return "Refused non-HTTPS URL scheme '\(scheme)'. HTTPS is required for web secret delivery."
        case .userInfoNotAllowed:
            return "URLs containing embedded userinfo ('user@host') are not allowed."
        case let .domainMismatch(expected, actual):
            return "Domain mismatch: target host '\(actual)' does not match bound domain '\(expected)'."
        case let .boundDomainMismatch(keyName, boundDomain, requestedDomain):
            return "Key '\(keyName)' is bound to domain '\(boundDomain)' and cannot be used with '\(requestedDomain)'."
        }
    }
}

/// Strict domain normalization and URL/domain boundary enforcement to prevent cross-domain leakage and SSRF.
public enum WebDomainPolicy {
    /// Normalizes a domain name (or extracts host from a full URL if `extractFromURL` is true)
    /// into a lowercase bare hostname, returning `nil` if invalid.
    public static func normalizeDomain(_ raw: String, extractFromURL: Bool = false) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let candidate: String
        if extractFromURL, trimmed.contains("://") {
            guard let url = URL(string: trimmed), let host = url.host else {
                return nil
            }
            candidate = host.lowercased()
        } else {
            candidate = trimmed.lowercased()
        }

        // Reject schemes, paths, ports, credentials, wildcards, whitespace.
        let forbidden: [Character] = ["/", ":", "@", "?", "#", "*", " ", "\t", "\n", "\r"]
        if candidate.contains(where: { forbidden.contains($0) }) {
            return nil
        }

        if candidate == "localhost" || candidate == "127.0.0.1" {
            return candidate
        }

        guard !candidate.hasPrefix("."), !candidate.hasSuffix("."), !candidate.contains("..") else {
            return nil
        }

        let labels = candidate.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return nil }
            guard !label.hasPrefix("-"), !label.hasSuffix("-") else { return nil }
            for scalar in label.unicodeScalars {
                let isLowerAlpha = (0x61...0x7A).contains(scalar.value)
                let isDigit = (0x30...0x39).contains(scalar.value)
                let isHyphen = scalar.value == 0x2D
                guard isLowerAlpha || isDigit || isHyphen else {
                    return nil
                }
            }
        }
        return candidate
    }

    public static func isLoopbackHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return lower == "127.0.0.1" || lower == "localhost" || lower == "::1"
    }

    /// Validates that `rawURL` uses HTTPS (or HTTP loopback only when `allowInsecureLoopback` is true),
    /// contains no userinfo, and its host matches `expectedDomain` exactly.
    public static func validateTargetURL(
        _ rawURL: String,
        expectedDomain: String,
        allowInsecureLoopback: Bool = false
    ) throws -> URL {
        guard let normalizedExpected = normalizeDomain(expectedDomain) else {
            throw WebDomainError.invalidDomain(expectedDomain)
        }
        guard let components = URLComponents(string: rawURL), let url = components.url else {
            throw WebDomainError.invalidURL(rawURL)
        }
        if components.user != nil || components.password != nil {
            throw WebDomainError.userInfoNotAllowed
        }
        guard let scheme = components.scheme?.lowercased(), !scheme.isEmpty else {
            throw WebDomainError.invalidURL(rawURL)
        }
        guard let host = components.host?.lowercased(), !host.isEmpty else {
            throw WebDomainError.invalidURL(rawURL)
        }

        if scheme == "https" {
            // Allowed
        } else if scheme == "http" && allowInsecureLoopback && isLoopbackHost(host) {
            // Explicitly permitted for local loopback testing
        } else {
            throw WebDomainError.insecureScheme(scheme)
        }

        guard host == normalizedExpected else {
            throw WebDomainError.domainMismatch(expected: normalizedExpected, actual: host)
        }
        return url
    }

    /// Ensures a Vault record's bound domain (if set) matches the requested domain exactly.
    public static func validateBoundDomain(
        keyName: String,
        boundDomain: String?,
        requestedDomain: String
    ) throws {
        guard let normalizedRequested = normalizeDomain(requestedDomain) else {
            throw WebDomainError.invalidDomain(requestedDomain)
        }
        guard let boundDomain, !boundDomain.isEmpty else {
            return
        }
        let normalizedBound = normalizeDomain(boundDomain) ?? boundDomain.lowercased()
        guard normalizedBound == normalizedRequested else {
            throw WebDomainError.boundDomainMismatch(
                keyName: keyName,
                boundDomain: normalizedBound,
                requestedDomain: normalizedRequested
            )
        }
    }

    /// Suggests a valid `^[A-Za-z_][A-Za-z0-9_]*$` Vault key name from a domain (e.g. `news.hada.io` -> `NEWS_HADA_IO_PASSWORD`).
    public static func suggestedPasswordKeyName(for domain: String) -> String {
        let normalized = normalizeDomain(domain, extractFromURL: true) ?? domain
        let mapped = normalized.uppercased().map { ch -> Character in
            if (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") {
                return ch
            }
            return "_"
        }
        var result = String(mapped)
        while result.contains("__") {
            result = result.replacingOccurrences(of: "__", with: "_")
        }
        result = result.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        if result.isEmpty {
            return "WEB_PASSWORD"
        }
        if let first = result.first, first >= "0" && first <= "9" {
            result = "SITE_" + result
        }
        return "\(result)_PASSWORD"
    }
}

/// A single cookie captured from an authenticated web login response.
public struct WebSessionCookie: Codable, Equatable, Sendable {
    public let name: String
    public let value: String
    public let domain: String
    public let path: String
    public let expiresAt: Date?
    public let isSecure: Bool
    public let isHTTPOnly: Bool

    public init(
        name: String,
        value: String,
        domain: String,
        path: String = "/",
        expiresAt: Date? = nil,
        isSecure: Bool = true,
        isHTTPOnly: Bool = true
    ) {
        self.name = name
        self.value = value
        self.domain = domain
        self.path = path
        self.expiresAt = expiresAt
        self.isSecure = isSecure
        self.isHTTPOnly = isHTTPOnly
    }
}

/// Encrypted payload stored inside the Vault for a domain-bound web session.
public struct WebSessionPayload: Codable, Equatable, Sendable {
    public let domain: String
    public let username: String?
    public let cookies: [WebSessionCookie]
    public let createdAt: Date

    public init(
        domain: String,
        username: String? = nil,
        cookies: [WebSessionCookie],
        createdAt: Date = Date()
    ) {
        self.domain = domain
        self.username = username
        self.cookies = cookies
        self.createdAt = createdAt
    }

    public func cookieHeaderValue() -> String {
        cookies.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
    }

    public func secretValuesForRedaction() -> [String] {
        var values: [String] = []
        let header = cookieHeaderValue()
        if !header.isEmpty {
            values.append(header)
        }
        for cookie in cookies where !cookie.value.isEmpty {
            values.append(cookie.value)
        }
        return values
    }

    public func encodeToJSONString() throws -> String {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(self)
        return String(decoding: data, as: UTF8.self)
    }

    public static func decode(from jsonString: String) throws -> WebSessionPayload {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(WebSessionPayload.self, from: Data(jsonString.utf8))
    }
}

/// Inspects HTTP responses for CAPTCHA / anti-bot challenges, login failures, and expired sessions.
/// Never attempts to bypass any challenge; callers must abort immediately when detected.
public enum WebResponseInspector {
    private static let captchaMarkers: [String] = [
        "g-recaptcha",
        "recaptcha",
        "hcaptcha",
        "cf-turnstile",
        "turnstile",
        "verify you are human",
        "are you human",
        "challenge-platform",
        "captcha",
    ]

    public static func detectCaptcha(in body: String, headers: [String: String] = [:]) -> Bool {
        let lowerBody = body.lowercased()
        for marker in captchaMarkers {
            if lowerBody.contains(marker) {
                return true
            }
        }
        for (key, value) in headers {
            let lowerKey = key.lowercased()
            let lowerVal = value.lowercased()
            if lowerKey == "cf-mitigated" && lowerVal.contains("challenge") {
                return true
            }
        }
        return false
    }

    public static func detectSessionExpired(statusCode: Int, finalURL: URL?, body: String) -> Bool {
        if statusCode == 401 || statusCode == 403 {
            return true
        }
        if let path = finalURL?.path.lowercased(),
           path.contains("/login") || path.contains("/signin") || path.contains("/auth/") {
            return true
        }
        let lowerBody = body.lowercased()
        if lowerBody.contains("session expired") || lowerBody.contains("please log in") || lowerBody.contains("login required") {
            return true
        }
        return false
    }
}

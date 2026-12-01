import Foundation
import KcSecretDomain

public struct WebHTTPRequest: Sendable {
    public let method: String
    public let url: URL
    public let expectedDomain: String
    public let allowInsecureLoopback: Bool
    public let headers: [String: String]
    public let body: Data?
    public let cookieHeader: String?
    public let timeoutSeconds: TimeInterval

    public init(
        method: String,
        url: URL,
        expectedDomain: String,
        allowInsecureLoopback: Bool = false,
        headers: [String: String] = [:],
        body: Data? = nil,
        cookieHeader: String? = nil,
        timeoutSeconds: TimeInterval = 30
    ) {
        self.method = method
        self.url = url
        self.expectedDomain = expectedDomain
        self.allowInsecureLoopback = allowInsecureLoopback
        self.headers = headers
        self.body = body
        self.cookieHeader = cookieHeader
        self.timeoutSeconds = timeoutSeconds
    }
}

public struct WebHTTPResponse: Sendable {
    public let statusCode: Int
    public let finalURL: URL
    public let headers: [String: String]
    public let body: Data
    public let setCookies: [WebSessionCookie]

    public init(
        statusCode: Int,
        finalURL: URL,
        headers: [String: String],
        body: Data,
        setCookies: [WebSessionCookie]
    ) {
        self.statusCode = statusCode
        self.finalURL = finalURL
        self.headers = headers
        self.body = body
        self.setCookies = setCookies
    }

    public var bodyText: String {
        String(decoding: body, as: UTF8.self)
    }
}

public enum WebHTTPClientError: Error, Equatable, CustomStringConvertible, Sendable {
    case domainViolation(WebDomainError)
    case nonHTTPResponse
    case networkError(String)
    case timeout

    public var description: String {
        switch self {
        case let .domainViolation(err):
            return err.description
        case .nonHTTPResponse:
            return "Server returned a non-HTTP response."
        case let .networkError(reason):
            return "HTTP request failed: \(reason)"
        case .timeout:
            return "HTTP request timed out."
        }
    }
}

public protocol WebHTTPClient: Sendable {
    func perform(_ request: WebHTTPRequest) throws -> WebHTTPResponse
}

/// Encodes key-value pairs as `application/x-www-form-urlencoded` UTF-8 data.
public enum WebFormEncoder {
    public static func encode(_ fields: [(String, String)]) -> Data {
        let encoded = fields.map { key, value in
            "\(percentEncode(key))=\(percentEncode(value))"
        }.joined(separator: "&")
        return Data(encoded.utf8)
    }

    private static func percentEncode(_ string: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return string.addingPercentEncoding(withAllowedCharacters: allowed) ?? string
    }
}

private final class DomainBoundRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private let expectedDomain: String
    private let allowInsecureLoopback: Bool
    private var capturedCookiesByName: [String: WebSessionCookie] = [:]
    private var redirectViolation: WebDomainError?
    private let initialCookieHeader: String?

    init(expectedDomain: String, allowInsecureLoopback: Bool, initialCookieHeader: String?) {
        self.expectedDomain = expectedDomain
        self.allowInsecureLoopback = allowInsecureLoopback
        self.initialCookieHeader = initialCookieHeader
    }

    func recordSetCookies(from response: HTTPURLResponse, url: URL) {
        var stringHeaders: [String: String] = [:]
        for (rawKey, rawValue) in response.allHeaderFields {
            guard let key = rawKey as? String, let value = rawValue as? String else { continue }
            stringHeaders[key] = value
        }
        let parsed = HTTPCookie.cookies(withResponseHeaderFields: stringHeaders, for: url)
        lock.lock()
        defer { lock.unlock() }
        for cookie in parsed {
            let entry = WebSessionCookie(
                name: cookie.name,
                value: cookie.value,
                domain: expectedDomain,
                path: cookie.path.isEmpty ? "/" : cookie.path,
                expiresAt: cookie.expiresDate,
                isSecure: cookie.isSecure,
                isHTTPOnly: cookie.isHTTPOnly
            )
            capturedCookiesByName[cookie.name] = entry
        }
    }

    func capturedCookies() -> [WebSessionCookie] {
        lock.lock()
        defer { lock.unlock() }
        return capturedCookiesByName.values.sorted { $0.name < $1.name }
    }

    func violation() -> WebDomainError? {
        lock.lock()
        defer { lock.unlock() }
        return redirectViolation
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        if let responseURL = response.url {
            recordSetCookies(from: response, url: responseURL)
        }

        guard let targetURL = request.url else {
            completionHandler(nil)
            return
        }

        do {
            _ = try WebDomainPolicy.validateTargetURL(
                targetURL.absoluteString,
                expectedDomain: expectedDomain,
                allowInsecureLoopback: allowInsecureLoopback
            )
        } catch let domainErr as WebDomainError {
            lock.lock()
            redirectViolation = domainErr
            lock.unlock()
            completionHandler(nil)
            return
        } catch {
            completionHandler(nil)
            return
        }

        var nextRequest = request
        let cookies = capturedCookies()
        if !cookies.isEmpty {
            let cookieHeader = cookies.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
            nextRequest.setValue(cookieHeader, forHTTPHeaderField: "Cookie")
        } else if let initialCookieHeader, !initialCookieHeader.isEmpty {
            nextRequest.setValue(initialCookieHeader, forHTTPHeaderField: "Cookie")
        }
        completionHandler(nextRequest)
    }
}

/// Ephemeral `URLSession`-backed HTTP client that strictly enforces domain isolation,
/// refuses cross-domain/non-HTTPS redirects, and never persists cookies to shared storage.
public final class URLSessionWebHTTPClient: WebHTTPClient, Sendable {
    public init() {}

    public func perform(_ request: WebHTTPRequest) throws -> WebHTTPResponse {
        do {
            _ = try WebDomainPolicy.validateTargetURL(
                request.url.absoluteString,
                expectedDomain: request.expectedDomain,
                allowInsecureLoopback: request.allowInsecureLoopback
            )
        } catch let domainErr as WebDomainError {
            throw WebHTTPClientError.domainViolation(domainErr)
        }

        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForRequest = request.timeoutSeconds
        config.timeoutIntervalForResource = request.timeoutSeconds

        let delegate = DomainBoundRedirectDelegate(
            expectedDomain: request.expectedDomain,
            allowInsecureLoopback: request.allowInsecureLoopback,
            initialCookieHeader: request.cookieHeader
        )
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        var urlRequest = URLRequest(url: request.url)
        urlRequest.httpMethod = request.method
        urlRequest.timeoutInterval = request.timeoutSeconds
        for (name, value) in request.headers {
            urlRequest.setValue(value, forHTTPHeaderField: name)
        }
        if let cookieHeader = request.cookieHeader, !cookieHeader.isEmpty {
            urlRequest.setValue(cookieHeader, forHTTPHeaderField: "Cookie")
        }
        urlRequest.httpBody = request.body

        let semaphore = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable {
            var data: Data?
            var response: URLResponse?
            var error: Error?
        }
        let box = Box()

        let task = session.dataTask(with: urlRequest) { data, response, error in
            box.data = data
            box.response = response
            box.error = error
            semaphore.signal()
        }
        task.resume()

        let waitResult = semaphore.wait(timeout: .now() + request.timeoutSeconds + 2)
        if waitResult == .timedOut {
            task.cancel()
            throw WebHTTPClientError.timeout
        }

        if let violation = delegate.violation() {
            throw WebHTTPClientError.domainViolation(violation)
        }

        if let error = box.error {
            throw WebHTTPClientError.networkError(error.localizedDescription)
        }

        guard let httpResponse = box.response as? HTTPURLResponse else {
            throw WebHTTPClientError.nonHTTPResponse
        }

        let finalURL = httpResponse.url ?? request.url
        delegate.recordSetCookies(from: httpResponse, url: finalURL)

        var responseHeaders: [String: String] = [:]
        for (rawKey, rawValue) in httpResponse.allHeaderFields {
            guard let key = rawKey as? String, let value = rawValue as? String else { continue }
            responseHeaders[key] = value
        }

        return WebHTTPResponse(
            statusCode: httpResponse.statusCode,
            finalURL: finalURL,
            headers: responseHeaders,
            body: box.data ?? Data(),
            setCookies: delegate.capturedCookies()
        )
    }
}

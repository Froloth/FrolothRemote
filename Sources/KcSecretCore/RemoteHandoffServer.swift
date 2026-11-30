import Darwin
import Foundation

public enum RemoteTunnelMode: String, Equatable, Sendable {
    case none
    case cloudflared
    case tailscale
}

public enum RemoteHandoffError: Error, Equatable, CustomStringConvertible {
    case authNotConfigured
    case insecurePublicURL(String)
    case bindFailed(errno: Int32, message: String)
    case tunnelUnavailable(String)

    public var description: String {
        switch self {
        case .authNotConfigured:
            return "Remote owner authentication is not configured. Run 'kc-secret auth init' in an interactive terminal first."
        case let .insecurePublicURL(url):
            return "Public URL '\(url)' must use https:// (plaintext http:// is only permitted on 127.0.0.1/localhost)."
        case let .bindFailed(code, message):
            return "Failed to bind loopback handoff server on 127.0.0.1 (errno \(code)): \(message)"
        case let .tunnelUnavailable(reason):
            return "Remote HTTPS tunnel failed: \(reason)"
        }
    }
}

public struct RemoteHandoffReadyInfo: Equatable, Sendable {
    public let keyName: String
    public let url: String
    public let localPort: UInt16
    public let expiresAt: Date
    public let tunnelMode: RemoteTunnelMode

    public init(
        keyName: String,
        url: String,
        localPort: UInt16,
        expiresAt: Date,
        tunnelMode: RemoteTunnelMode
    ) {
        self.keyName = keyName
        self.url = url
        self.localPort = localPort
        self.expiresAt = expiresAt
        self.tunnelMode = tunnelMode
    }
}

public enum RemoteHandoffOutcome: Equatable, Sendable {
    case completed(RemoteHandoffCompletion)
    case burned
    case expired
}

public protocol RemoteHandoffRunner {
    func runSession(
        keyName: String,
        reason: String?,
        secretPolicy: SecretPolicy,
        totpSecret: Data,
        timeoutSeconds: Int,
        port: UInt16,
        publicURL: String?,
        tunnelMode: RemoteTunnelMode,
        onReady: (RemoteHandoffReadyInfo) -> Void,
        onVerifiedSecret: (String) throws -> Void
    ) throws -> RemoteHandoffOutcome
}

/// Validates that any external public URL uses HTTPS (plaintext HTTP is strictly restricted to loopback).
public enum PublicURLValidator {
    public static func validateAndNormalize(_ rawURL: String) throws -> String {
        guard let components = URLComponents(string: rawURL),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty
        else {
            throw RemoteHandoffError.insecurePublicURL(rawURL)
        }

        let isLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
        if scheme == "https" || (scheme == "http" && isLoopback) {
            var trimmed = rawURL
            while trimmed.hasSuffix("/") {
                trimmed.removeLast()
            }
            return trimmed
        }
        throw RemoteHandoffError.insecurePublicURL(rawURL)
    }
}

/// Loopback-only (`127.0.0.1`) HTTP/1.1 server for one-time, TOTP-verified remote secret handoff.
/// Never binds to `0.0.0.0`; external access requires an HTTPS tunnel (`--tunnel` or `--public-url https://...`).
public struct LoopbackRemoteHandoffRunner: RemoteHandoffRunner {
    private static let maxRequestBytes = 65_536

    public init() {}

    public func runSession(
        keyName: String,
        reason: String?,
        secretPolicy: SecretPolicy,
        totpSecret: Data,
        timeoutSeconds: Int,
        port: UInt16,
        publicURL: String?,
        tunnelMode: RemoteTunnelMode,
        onReady: (RemoteHandoffReadyInfo) -> Void,
        onVerifiedSecret: (String) throws -> Void
    ) throws -> RemoteHandoffOutcome {
        let validatedPublicBase: String?
        if let publicURL {
            validatedPublicBase = try PublicURLValidator.validateAndNormalize(publicURL)
        } else {
            validatedPublicBase = nil
        }

        let sessionToken = try TOTPAuth.randomURLSafeToken(byteCount: 32)
        let csrfToken = try TOTPAuth.randomURLSafeToken(byteCount: 32)
        let expiresAt = Date().addingTimeInterval(TimeInterval(timeoutSeconds))

        let session = RemoteHandoffSession(
            keyName: keyName,
            reason: reason,
            secretPolicy: secretPolicy,
            sessionToken: sessionToken,
            csrfToken: csrfToken,
            expiresAt: expiresAt
        )

        let (listenFD, boundPort) = try Self.openLoopbackListener(port: port)
        defer { Darwin.close(listenFD) }

        var tunnelProcess: Process?
        defer {
            if let proc = tunnelProcess, proc.isRunning {
                proc.terminate()
                proc.waitUntilExit()
            }
        }

        let baseURL: String
        if let validatedPublicBase {
            baseURL = validatedPublicBase
        } else {
            switch tunnelMode {
            case .none:
                baseURL = "http://127.0.0.1:\(boundPort)"
            case .cloudflared:
                let (proc, tunnelURL) = try Self.startCloudflaredTunnel(localPort: boundPort)
                tunnelProcess = proc
                baseURL = tunnelURL
            case .tailscale:
                throw RemoteHandoffError.tunnelUnavailable(
                    "Use 'tailscale serve --https=443 http://127.0.0.1:\(boundPort)' and pass '--public-url https://<your-host>.ts.net'."
                )
            }
        }

        let fullURL = "\(baseURL)\(session.expectedPath)"
        onReady(RemoteHandoffReadyInfo(
            keyName: keyName,
            url: fullURL,
            localPort: boundPort,
            expiresAt: expiresAt,
            tunnelMode: tunnelMode
        ))

        while true {
            let now = Date()
            session.checkExpiry(now: now)
            switch session.state {
            case let .completed(info):
                return .completed(info)
            case .burned:
                return .burned
            case .expired:
                return .expired
            case .active:
                break
            }

            let remainingMs = max(50, min(500, Int32(expiresAt.timeIntervalSince(now) * 1000)))
            var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, remainingMs)
            if ready <= 0 {
                continue
            }

            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }
            if clientFD < 0 {
                continue
            }

            Self.handleClientConnection(
                clientFD: clientFD,
                session: session,
                totpSecret: totpSecret,
                onVerifiedSecret: onVerifiedSecret
            )
        }
    }

    private static func openLoopbackListener(port: UInt16) throws -> (fd: Int32, port: UInt16) {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let code = errno
            throw RemoteHandoffError.bindFailed(errno: code, message: String(cString: strerror(code)))
        }

        var reuse: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let code = errno
            Darwin.close(fd)
            throw RemoteHandoffError.bindFailed(errno: code, message: String(cString: strerror(code)))
        }

        guard Darwin.listen(fd, 8) == 0 else {
            let code = errno
            Darwin.close(fd)
            throw RemoteHandoffError.bindFailed(errno: code, message: String(cString: strerror(code)))
        }

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &boundLen)
            }
        }
        return (fd, UInt16(bigEndian: boundAddr.sin_port))
    }

    private static func handleClientConnection(
        clientFD: Int32,
        session: RemoteHandoffSession,
        totpSecret: Data,
        onVerifiedSecret: (String) throws -> Void
    ) {
        defer { Darwin.close(clientFD) }

        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        guard let rawRequest = readHTTPRequest(from: clientFD) else {
            return
        }

        let response: HTTPResponse
        if let parsed = HTTPRequestParser.parse(rawRequest) {
            response = session.handle(
                request: parsed,
                totpSecret: totpSecret,
                now: Date(),
                onVerifiedSecret: onVerifiedSecret
            )
        } else {
            response = .json(400, "Bad Request", ["ok": false, "error": "malformed_request"])
        }

        let wire = response.serialize()
        wire.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var sent = 0
            while sent < rawBuf.count {
                let n = Darwin.write(clientFD, base.advanced(by: sent), rawBuf.count - sent)
                if n > 0 {
                    sent += n
                } else if n < 0, errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    }

    private static func readHTTPRequest(from fd: Int32) -> Data? {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        let delimiter = Data("\r\n\r\n".utf8)
        var expectedTotalLength: Int?

        while data.count < maxRequestBytes {
            let n = Darwin.read(fd, &buffer, min(buffer.count, maxRequestBytes - data.count))
            if n > 0 {
                data.append(buffer, count: n)
                if expectedTotalLength == nil, let range = data.range(of: delimiter) {
                    let headerEnd = range.upperBound
                    let headerText = String(decoding: data[..<range.lowerBound], as: UTF8.self)
                    let contentLength = extractContentLength(headerText) ?? 0
                    expectedTotalLength = headerEnd + contentLength
                }
                if let expected = expectedTotalLength, data.count >= expected {
                    break
                }
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                break
            }
        }
        return data.isEmpty ? nil : data
    }

    private static func extractContentLength(_ headers: String) -> Int? {
        for line in headers.components(separatedBy: "\r\n") {
            let lower = line.lowercased()
            if lower.hasPrefix("content-length:") {
                let raw = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                return Int(raw)
            }
        }
        return nil
    }

    private static func startCloudflaredTunnel(localPort: UInt16) throws -> (Process, String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        proc.arguments = ["cloudflared", "tunnel", "--url", "http://127.0.0.1:\(localPort)"]
        let stderrPipe = Pipe()
        proc.standardError = stderrPipe
        proc.standardOutput = Pipe()

        do {
            try proc.run()
        } catch {
            throw RemoteHandoffError.tunnelUnavailable("Could not launch 'cloudflared': \(error.localizedDescription)")
        }

        let deadline = Date().addingTimeInterval(15)
        var collected = ""
        let handle = stderrPipe.fileHandleForReading

        while Date() < deadline {
            if !proc.isRunning {
                break
            }
            var pfd = pollfd(fd: handle.fileDescriptor, events: Int16(POLLIN), revents: 0)
            if Darwin.poll(&pfd, 1, 200) > 0 {
                let chunk = handle.availableData
                if !chunk.isEmpty {
                    collected += String(decoding: chunk, as: UTF8.self)
                    if let url = extractTryCloudflareURL(from: collected) {
                        return (proc, url)
                    }
                }
            }
        }

        if proc.isRunning {
            proc.terminate()
            proc.waitUntilExit()
        }
        throw RemoteHandoffError.tunnelUnavailable("Timed out waiting for cloudflared HTTPS URL. Ensure 'cloudflared' is installed.")
    }

    private static func extractTryCloudflareURL(from text: String) -> String? {
        let pattern = #"https://[A-Za-z0-9-]+\.trycloudflare\.com"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              let range = Range(match.range, in: text)
        else {
            return nil
        }
        return String(text[range])
    }
}

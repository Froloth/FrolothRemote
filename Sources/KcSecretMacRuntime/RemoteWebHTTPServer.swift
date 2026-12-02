#if os(macOS)
import Darwin
import Foundation
import KcSecretProtocol

/// Live HTTP/1.1 server hosting `RemoteWebSessionV2` (WebAuthn Passkey + E2EE delivery)
/// and `SealedDropService` (`GET /drop/<id>`, `POST /drop/<id>/claim`) over loopback or Tailnet Serve.
public final class RemoteWebHTTPServer: @unchecked Sendable {
    public let session: RemoteWebSessionV2?
    public let sealedDropService: SealedDropService?
    public let bindAddress: String
    public private(set) var port: UInt16
    private let onVerifiedSecret: @Sendable (String) throws -> Void

    private let stateLock = NSLock()
    private let completionSemaphore = DispatchSemaphore(value: 0)
    private let queue = DispatchQueue(label: "io.kc-secret.remote-web-http", attributes: .concurrent)
    private var listenFD: Int32 = -1
    private var isRunning = false
    private var signaledCompletion = false

    public init(
        session: RemoteWebSessionV2? = nil,
        sealedDropService: SealedDropService? = nil,
        bindAddress: String = "127.0.0.1",
        port: UInt16 = 0,
        onVerifiedSecret: @escaping @Sendable (String) throws -> Void = { _ in }
    ) {
        self.session = session
        self.sealedDropService = sealedDropService
        self.bindAddress = bindAddress
        self.port = port
        self.onVerifiedSecret = onVerifiedSecret
    }

    deinit {
        stop()
    }

    public func start() throws {
        stateLock.lock()
        if isRunning {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: POSIXError.errorDomain, code: Int(errno), userInfo: [
                NSLocalizedDescriptionKey: String(cString: strerror(errno)),
            ])
        }

        var reuse: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        if bindAddress == "0.0.0.0" {
            addr.sin_addr = in_addr(s_addr: INADDR_ANY)
        } else {
            _ = Darwin.inet_pton(AF_INET, bindAddress, &addr.sin_addr)
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let code = errno
            Darwin.close(fd)
            throw NSError(domain: POSIXError.errorDomain, code: Int(code), userInfo: [
                NSLocalizedDescriptionKey: String(cString: strerror(code)),
            ])
        }

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &boundLen)
            }
        }
        self.port = UInt16(bigEndian: boundAddr.sin_port)

        guard Darwin.listen(fd, 32) == 0 else {
            let code = errno
            Darwin.close(fd)
            throw NSError(domain: POSIXError.errorDomain, code: Int(code), userInfo: [
                NSLocalizedDescriptionKey: String(cString: strerror(code)),
            ])
        }

        stateLock.lock()
        self.listenFD = fd
        self.isRunning = true
        stateLock.unlock()

        queue.async { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }
    }

    public func stop() {
        stateLock.lock()
        let fd = listenFD
        listenFD = -1
        isRunning = false
        stateLock.unlock()
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    public func waitUntilFinished(timeoutSeconds: TimeInterval) -> RemoteWebSessionV2.State {
        let deadline = DispatchTime.now() + max(0.05, timeoutSeconds)
        _ = completionSemaphore.wait(timeout: deadline)
        session?.checkExpiry(now: Date())
        return session?.state ?? .expired
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, 200)
            stateLock.lock()
            let active = isRunning
            stateLock.unlock()
            if !active { break }
            if ready <= 0 { continue }

            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }
            queue.async { [weak self] in
                self?.handleClient(fd: clientFD)
            }
        }
    }

    private func handleClient(fd: Int32) {
        defer { Darwin.close(fd) }
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        guard let parsed = readHTTPRequest(fd: fd) else { return }
        let pathOnly = parsed.target.split(separator: "?", maxSplits: 1).first.map(String.init) ?? parsed.target

        if pathOnly.hasPrefix("/drop/"), let dropResponse = routeSealedDrop(method: parsed.method, path: pathOnly, headers: parsed.headers, body: parsed.body) {
            writeHTTPResponse(
                fd: fd,
                statusCode: dropResponse.statusCode,
                reason: statusPhrase(dropResponse.statusCode),
                contentType: dropResponse.contentType,
                extraHeaders: dropResponse.headers,
                cspNonce: nil,
                body: dropResponse.body
            )
            return
        }

        if let session {
            let webReq = RemoteWebRequest(
                method: parsed.method,
                path: pathOnly,
                headers: parsed.headers,
                body: parsed.body
            )
            let resp = session.handle(request: webReq, now: Date(), onVerifiedSecret: onVerifiedSecret)
            writeHTTPResponse(
                fd: fd,
                statusCode: resp.statusCode,
                reason: resp.reasonPhrase,
                contentType: resp.contentType,
                extraHeaders: ["Cache-Control": "no-store"],
                cspNonce: resp.cspNonce,
                body: resp.body
            )
            switch session.state {
            case .completed, .burned, .expired:
                signalCompletionOnce()
            case .active:
                break
            }
            return
        }

        let notFound = Data(#"{"error":"not_found"}"#.utf8)
        writeHTTPResponse(fd: fd, statusCode: 404, reason: "Not Found", contentType: "application/json", extraHeaders: [:], cspNonce: nil, body: notFound)
    }

    private func routeSealedDrop(
        method: String,
        path: String,
        headers: [String: String],
        body: Data
    ) -> SealedDropHTTPResponse? {
        guard let service = sealedDropService else { return nil }
        let comps = path.split(separator: "/").map(String.init)
        // /drop/<uuid> or /drop/<uuid>/claim
        guard comps.count >= 2, comps[0] == "drop", let dropID = UUID(uuidString: comps[1]) else {
            return SealedDropHTTPResponse(statusCode: 404, contentType: "application/json", body: Data(#"{"error":"invalid_drop_id"}"#.utf8))
        }
        if method == "GET", comps.count == 2 {
            return service.handleGetConfirmationPage(dropID: dropID)
        }
        if method == "POST", comps.count == 3, comps[2] == "claim" {
            let obj = (try? JSONSerialization.jsonObject(with: body) as? [String: Any]) ?? [:]
            let tokenB64 = obj["claimTokenBase64"] as? String ?? ""
            return service.handlePostClaim(
                dropID: dropID,
                claimTokenBase64: tokenB64,
                secFetchSite: headers["sec-fetch-site"]
            )
        }
        return SealedDropHTTPResponse(statusCode: 404, contentType: "application/json", body: Data(#"{"error":"not_found"}"#.utf8))
    }

    private func signalCompletionOnce() {
        stateLock.lock()
        let first = !signaledCompletion
        signaledCompletion = true
        stateLock.unlock()
        if first {
            completionSemaphore.signal()
        }
    }

    private struct ParsedHTTPRequest {
        let method: String
        let target: String
        let headers: [String: String]
        let body: Data
    }

    private func readHTTPRequest(fd: Int32) -> ParsedHTTPRequest? {
        var buffer = Data()
        var scratch = [UInt8](repeating: 0, count: 8192)
        let sep = Data("\r\n\r\n".utf8)
        var headerRange: Range<Data.Index>?

        while buffer.count < 512 * 1024 {
            if let r = buffer.range(of: sep) {
                headerRange = r
                break
            }
            let n = Darwin.read(fd, &scratch, scratch.count)
            if n <= 0 { break }
            buffer.append(contentsOf: scratch[0..<n])
        }
        guard let hRange = headerRange else { return nil }
        let headerText = String(decoding: buffer[..<hRange.lowerBound], as: UTF8.self)
        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let name = line[..<colon].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
                headers[name] = value
            }
        }

        let contentLen = min(256 * 1024, max(0, Int(headers["content-length"] ?? "0") ?? 0))
        var body = Data(buffer[hRange.upperBound...])
        while body.count < contentLen {
            let remaining = contentLen - body.count
            let n = Darwin.read(fd, &scratch, min(scratch.count, remaining))
            if n <= 0 { break }
            body.append(contentsOf: scratch[0..<n])
        }
        if body.count > contentLen {
            body = Data(body.prefix(contentLen))
        }
        return ParsedHTTPRequest(method: method, target: target, headers: headers, body: body)
    }

    private func writeHTTPResponse(
        fd: Int32,
        statusCode: Int,
        reason: String,
        contentType: String,
        extraHeaders: [String: String],
        cspNonce: String?,
        body: Data
    ) {
        var header = "HTTP/1.1 \(statusCode) \(reason)\r\n"
        header += "Content-Type: \(contentType)\r\n"
        header += "Content-Length: \(body.count)\r\n"
        header += "Connection: close\r\n"
        header += "X-Content-Type-Options: nosniff\r\n"
        if let cspNonce {
            header += "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-\(cspNonce)'; connect-src 'self'\r\n"
        }
        for (k, v) in extraHeaders {
            header += "\(k): \(v)\r\n"
        }
        header += "\r\n"

        var wire = Data(header.utf8)
        wire.append(body)
        wire.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.write(fd, base.advanced(by: sent), raw.count - sent)
                if n > 0 { sent += n }
                else if n < 0 && errno == EINTR { continue }
                else { break }
            }
        }
    }

    private func statusPhrase(_ code: Int) -> String {
        switch code {
        case 200: return "OK"
        case 400: return "Bad Request"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 410: return "Gone"
        case 429: return "Too Many Requests"
        default: return "Error"
        }
    }
}
#endif

#if os(macOS)
import Darwin
import Foundation
import KcSecretProtocol

public enum UnixSocketIPCError: Error, Equatable, CustomStringConvertible {
    case socketPathTooLong(String)
    case directoryCreationFailed(String)
    case bindFailed(errno: Int32, message: String)
    case connectFailed(errno: Int32, message: String)
    case peerRejected(uid: UInt32)
    case ioFailed(String)
    case frameTooLarge(Int)
    case codecFailed(String)

    public var description: String {
        switch self {
        case let .socketPathTooLong(path):
            return "Unix domain socket path exceeds sun_path limit: \(path)"
        case let .directoryCreationFailed(reason):
            return "Failed to create IPC socket directory: \(reason)"
        case let .bindFailed(code, message):
            return "Failed to bind IPC Unix socket (errno \(code)): \(message)"
        case let .connectFailed(code, message):
            return "Failed to connect to KCSecretMac IPC socket (errno \(code)): \(message)"
        case let .peerRejected(uid):
            return "Rejected IPC peer with mismatched UID \(uid)."
        case let .ioFailed(reason):
            return "IPC socket I/O failed: \(reason)"
        case let .frameTooLarge(size):
            return "IPC frame exceeds maximum allowed size (\(size) bytes)."
        case let .codecFailed(reason):
            return "IPC JSON codec failed: \(reason)"
        }
    }
}

/// Shared socket path resolver and length-prefixed JSON framing helpers.
public enum UnixSocketIPCConfig {
    public static let maxFrameBytes = 256 * 1024

    public static func defaultSocketURL(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL {
        if let custom = environment["KC_SECRET_IPC_SOCKET"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !custom.isEmpty {
            return URL(fileURLWithPath: custom)
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("ipc.sock", isDirectory: false)
    }

    static func makeSockAddr(path: String) throws -> (sockaddr_un, socklen_t) {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < capacity else {
            throw UnixSocketIPCError.socketPathTooLong(path)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in pathBytes.enumerated() {
                raw[index] = byte
            }
        }
        let length = socklen_t(MemoryLayout<sa_family_t>.size + 1 + pathBytes.count + 1)
        addr.sun_len = UInt8(min(Int(UInt8.max), Int(length)))
        return (addr, socklen_t(MemoryLayout<sockaddr_un>.size))
    }

    static func writeFrame(_ payload: Data, to fd: Int32) throws {
        guard payload.count <= maxFrameBytes else {
            throw UnixSocketIPCError.frameTooLarge(payload.count)
        }
        var lengthBE = UInt32(payload.count).bigEndian
        var framed = Data(bytes: &lengthBE, count: 4)
        framed.append(payload)
        try writeAll(framed, to: fd)
    }

    static func readFrame(from fd: Int32) throws -> Data {
        let header = try readExact(count: 4, from: fd)
        let length = header.withUnsafeBytes { raw -> UInt32 in
            raw.loadUnaligned(as: UInt32.self).bigEndian
        }
        let byteCount = Int(length)
        guard byteCount > 0, byteCount <= maxFrameBytes else {
            throw UnixSocketIPCError.frameTooLarge(byteCount)
        }
        return try readExact(count: byteCount, from: fd)
    }

    private static func writeAll(_ data: Data, to fd: Int32) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.write(fd, base.advanced(by: sent), raw.count - sent)
                if n > 0 {
                    sent += n
                } else if n < 0, errno == EINTR {
                    continue
                } else {
                    throw UnixSocketIPCError.ioFailed(String(cString: strerror(errno)))
                }
            }
        }
    }

    private static func readExact(count: Int, from fd: Int32) throws -> Data {
        var buffer = [UInt8](repeating: 0, count: count)
        var received = 0
        while received < count {
            let n = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: received), count - received)
            }
            if n > 0 {
                received += n
            } else if n == 0 {
                throw UnixSocketIPCError.ioFailed("Unexpected EOF on IPC socket.")
            } else if errno == EINTR {
                continue
            } else {
                throw UnixSocketIPCError.ioFailed(String(cString: strerror(errno)))
            }
        }
        return Data(buffer)
    }

    static func inspectPeer(fd: Int32, expectedUID: uid_t = Darwin.geteuid()) throws -> IPCPeerContext {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0 else {
            throw UnixSocketIPCError.ioFailed("getpeereid failed: \(String(cString: strerror(errno)))")
        }
        guard peerUID == expectedUID else {
            throw UnixSocketIPCError.peerRejected(uid: peerUID)
        }

        var peerPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        _ = Darwin.getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidLen)

        let processName = resolveProcessName(pid: peerPID) ?? "pid-\(peerPID)"
        return IPCPeerContext(uid: peerUID, pid: peerPID, processName: processName)
    }

    private static func resolveProcessName(pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var nameBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let count = proc_name(pid, &nameBuf, UInt32(nameBuf.count))
        guard count > 0 else { return nil }
        let utf8 = nameBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(bytes: utf8, encoding: .utf8)
    }
}

/// Same-UID Unix Domain Socket server hosted by `KCSecretMac` (0700 dir, 0600 socket).
public final class UnixSocketIPCServer: @unchecked Sendable {
    public typealias RequestHandler = @Sendable (IPCRequestEnvelope, IPCPeerContext) -> IPCResponseEnvelope

    public let socketURL: URL
    private let handler: RequestHandler
    private let queue = DispatchQueue(label: "io.kc-secret.ipc.server", attributes: .concurrent)
    private let stateLock = NSLock()
    private var listenFD: Int32 = -1
    private var isRunning = false

    public init(
        socketURL: URL = UnixSocketIPCConfig.defaultSocketURL(),
        handler: @escaping RequestHandler
    ) {
        self.socketURL = socketURL
        self.handler = handler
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

        let dir = socketURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw UnixSocketIPCError.directoryCreationFailed(error.localizedDescription)
        }

        // Remove stale socket file if present.
        _ = Darwin.unlink(socketURL.path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw UnixSocketIPCError.bindFailed(errno: errno, message: String(cString: strerror(errno)))
        }

        do {
            var (addr, addrLen) = try UnixSocketIPCConfig.makeSockAddr(path: socketURL.path)
            let bindResult = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, addrLen)
                }
            }
            guard bindResult == 0 else {
                let code = errno
                Darwin.close(fd)
                throw UnixSocketIPCError.bindFailed(errno: code, message: String(cString: strerror(code)))
            }

            // Restrict socket access strictly to current user (0600).
            _ = Darwin.chmod(socketURL.path, 0o600)

            guard Darwin.listen(fd, 16) == 0 else {
                let code = errno
                Darwin.close(fd)
                _ = Darwin.unlink(socketURL.path)
                throw UnixSocketIPCError.bindFailed(errno: code, message: String(cString: strerror(code)))
            }
        } catch {
            throw error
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
        let wasRunning = isRunning
        listenFD = -1
        isRunning = false
        stateLock.unlock()

        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        if wasRunning {
            _ = Darwin.unlink(socketURL.path)
        }
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, 250)

            stateLock.lock()
            let active = isRunning
            stateLock.unlock()
            if !active {
                break
            }
            if ready <= 0 {
                continue
            }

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

        var timeout = timeval(tv_sec: 130, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        guard let peer = try? UnixSocketIPCConfig.inspectPeer(fd: fd) else {
            return
        }

        guard let requestData = try? UnixSocketIPCConfig.readFrame(from: fd) else {
            return
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601

        let response: IPCResponseEnvelope
        if let request = try? decoder.decode(IPCRequestEnvelope.self, from: requestData) {
            response = handler(request, peer)
        } else {
            response = .failure(
                id: UUID(),
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "Malformed IPC request payload.",
                nextAction: "Upgrade kc-secret CLI and KCSecretMac to matching versions."
            )
        }

        if let encoded = try? encoder.encode(response) {
            try? UnixSocketIPCConfig.writeFrame(encoded, to: fd)
        }
    }
}

/// Client interface used by `kc-secret` CLI to communicate with `KCSecretMac` over Unix Domain Socket.
public protocol DaemonIPCClient: Sendable {
    func isDaemonReachable() -> Bool
    func send(_ request: IPCRequestEnvelope) throws -> IPCResponseEnvelope
}

public struct UnixSocketIPCClient: DaemonIPCClient {
    public let socketURL: URL
    public let timeoutSeconds: Int

    public init(
        socketURL: URL = UnixSocketIPCConfig.defaultSocketURL(),
        timeoutSeconds: Int = 130
    ) {
        self.socketURL = socketURL
        self.timeoutSeconds = timeoutSeconds
    }

    public func isDaemonReachable() -> Bool {
        guard FileManager.default.fileExists(atPath: socketURL.path) else {
            return false
        }
        guard let response = try? send(IPCRequestEnvelope(method: .ping)) else {
            return false
        }
        return response.ok
    }

    public func send(_ request: IPCRequestEnvelope) throws -> IPCResponseEnvelope {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw UnixSocketIPCError.connectFailed(errno: errno, message: String(cString: strerror(errno)))
        }
        defer { Darwin.close(fd) }

        var timeout = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var (addr, addrLen) = try UnixSocketIPCConfig.makeSockAddr(path: socketURL.path)
        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, addrLen)
            }
        }
        guard connectResult == 0 else {
            let code = errno
            throw UnixSocketIPCError.connectFailed(errno: code, message: String(cString: strerror(code)))
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let payload: Data
        do {
            payload = try encoder.encode(request)
        } catch {
            throw UnixSocketIPCError.codecFailed(error.localizedDescription)
        }

        try UnixSocketIPCConfig.writeFrame(payload, to: fd)
        let responseData = try UnixSocketIPCConfig.readFrame(from: fd)

        do {
            return try decoder.decode(IPCResponseEnvelope.self, from: responseData)
        } catch {
            throw UnixSocketIPCError.codecFailed(error.localizedDescription)
        }
    }
}
#endif

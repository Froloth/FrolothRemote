#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import KcSecretProtocol
import Security

public enum UnixSocketIPCError: Error, Equatable, CustomStringConvertible {
    case socketPathTooLong(String)
    case directoryCreationFailed(String)
    case symlinkRejected(String)
    case bindFailed(errno: Int32, message: String)
    case connectFailed(errno: Int32, message: String)
    case peerRejected(uid: UInt32)
    case peerSignatureRejected(String)
    case ioFailed(String)
    case frameTooLarge(Int)
    case codecFailed(String)

    public var description: String {
        switch self {
        case let .socketPathTooLong(path):
            return "Unix domain socket path exceeds sun_path limit: \(path)"
        case let .directoryCreationFailed(reason):
            return "Failed to create IPC socket directory: \(reason)"
        case let .symlinkRejected(path):
            return "Refusing symlink on IPC socket path: \(path)"
        case let .bindFailed(code, message):
            return "Failed to bind IPC Unix socket (errno \(code)): \(message)"
        case let .connectFailed(code, message):
            return "Failed to connect to KCSecretMac IPC socket (errno \(code)): \(message)"
        case let .peerRejected(uid):
            return "Rejected IPC peer with mismatched UID \(uid)."
        case let .peerSignatureRejected(reason):
            return "Rejected IPC peer code signature: \(reason)"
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
    public static let maxFrameBytes = 2 * 1024 * 1024
    private static let localPeerTokenOption: Int32 = 0x006 // SOL_LOCAL / LOCAL_PEERTOKEN

    /// Returns the fixed per-user IPC socket location inside Application Support.
    /// Does NOT honor environment variable overrides (`KC_SECRET_IPC_SOCKET` removed to prevent redirection).
    public static func defaultSocketURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("ipc.sock", isDirectory: false)
    }

    /// Rejects symlinks on the socket path itself and its immediate container directory,
    /// and verifies directory ownership matches the current user when present.
    public static func verifySocketPathSecurity(at socketURL: URL, expectedUID: uid_t = Darwin.geteuid()) throws {
        let dirURL = socketURL.deletingLastPathComponent()
        var dirStat = stat()
        if Darwin.lstat(dirURL.path, &dirStat) == 0 {
            if (dirStat.st_mode & S_IFMT) == S_IFLNK {
                throw UnixSocketIPCError.symlinkRejected(dirURL.path)
            }
            if (dirStat.st_mode & S_IFMT) != S_IFDIR {
                throw UnixSocketIPCError.directoryCreationFailed("IPC parent path is not a directory: \(dirURL.path)")
            }
            if dirStat.st_uid != expectedUID {
                throw UnixSocketIPCError.peerRejected(uid: dirStat.st_uid)
            }
        }

        var sockStat = stat()
        if Darwin.lstat(socketURL.path, &sockStat) == 0 {
            if (sockStat.st_mode & S_IFMT) == S_IFLNK {
                throw UnixSocketIPCError.symlinkRejected(socketURL.path)
            }
            if (sockStat.st_mode & S_IFMT) != S_IFSOCK {
                throw UnixSocketIPCError.bindFailed(
                    errno: EEXIST,
                    message: "Refusing non-socket node at \(socketURL.path)"
                )
            }
            if sockStat.st_uid != expectedUID {
                throw UnixSocketIPCError.peerRejected(uid: sockStat.st_uid)
            }
        }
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

    /// Requirement string for a first-party Apple-anchored signature, or nil when an input is not a safe literal.
    static func appleSignedRequirementString(expectedTeamID: String, expectedSigningID: String) -> String? {
        let teamAllowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        let idAllowed = teamAllowed.union(CharacterSet(charactersIn: ".-_"))
        guard !expectedTeamID.isEmpty, !expectedSigningID.isEmpty,
              expectedTeamID.unicodeScalars.allSatisfy({ teamAllowed.contains($0) }),
              expectedSigningID.unicodeScalars.allSatisfy({ idAllowed.contains($0) }) else {
            return nil
        }
        return "anchor apple generic and certificate leaf[subject.OU] = \"\(expectedTeamID)\" "
            + "and identifier \"\(expectedSigningID)\""
    }

    /// Validates `code` against the Apple certificate chain pinned to `expectedTeamID` + `expectedSigningID`.
    /// Returns false for ad-hoc, self-signed, or differently identified code.
    public static func verifyAppleSignedRequirement(
        code: SecCode,
        expectedTeamID: String,
        expectedSigningID: String
    ) -> Bool {
        guard let text = appleSignedRequirementString(expectedTeamID: expectedTeamID, expectedSigningID: expectedSigningID) else {
            return false
        }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, SecCSFlags(), &requirement) == errSecSuccess,
              let requirement else {
            return false
        }
        return SecCodeCheckValidity(code, SecCSFlags(), requirement) == errSecSuccess
    }

    /// True when `code` chains to the Apple root with a generic (Apple Developer / Developer ID) anchor.
    static func isAppleGenericAnchored(code: SecCode) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple generic" as CFString, SecCSFlags(), &requirement) == errSecSuccess,
              let requirement else {
            return false
        }
        return SecCodeCheckValidity(code, SecCSFlags(), requirement) == errSecSuccess
    }

    static func isDeveloperIDApplication(code: SecCode) -> Bool {
        let text = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "
            + "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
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

        var token = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        guard Darwin.getsockopt(fd, SOL_LOCAL, localPeerTokenOption, &token, &tokenLen) == 0,
              tokenLen == socklen_t(MemoryLayout<audit_token_t>.size) else {
            throw UnixSocketIPCError.peerSignatureRejected(
                "LOCAL_PEERTOKEN failed: \(String(cString: strerror(errno)))"
            )
        }
        let auditTokenData = withUnsafeBytes(of: token) { Data($0) }

        var peerPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        _ = Darwin.getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidLen)
        if peerPID <= 0 {
            peerPID = pid_t(bitPattern: token.val.5)
        }

        let secAttrs: [String: Any] = [
            kSecGuestAttributeAudit as String: auditTokenData,
        ]
        var secCode: SecCode?
        let guestStatus = SecCodeCopyGuestWithAttributes(nil, secAttrs as CFDictionary, [], &secCode)
        guard guestStatus == errSecSuccess, let secCode else {
            throw UnixSocketIPCError.peerSignatureRejected(
                "SecCodeCopyGuestWithAttributes failed (\(guestStatus))"
            )
        }

        let validStatus = SecCodeCheckValidity(secCode, [], nil)
        guard validStatus == errSecSuccess else {
            throw UnixSocketIPCError.peerSignatureRejected(
                "SecCodeCheckValidity failed (\(validStatus))"
            )
        }

        let isAppleGenericSigned = isAppleGenericAnchored(code: secCode)

        var staticCode: SecStaticCode?
        let staticStatus = SecCodeCopyStaticCode(secCode, [], &staticCode)
        guard staticStatus == errSecSuccess, let staticCode else {
            throw UnixSocketIPCError.peerSignatureRejected(
                "SecCodeCopyStaticCode failed (\(staticStatus))"
            )
        }

        var infoCF: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            staticCode,
            SecCSFlags(rawValue: UInt32(kSecCSSigningInformation)),
            &infoCF
        )
        guard infoStatus == errSecSuccess, let info = infoCF as? [String: Any] else {
            throw UnixSocketIPCError.peerSignatureRejected(
                "SecCodeCopySigningInformation failed (\(infoStatus))"
            )
        }

        var pathCF: CFURL?
        _ = SecCodeCopyPath(staticCode, [], &pathCF)
        let resolvedPath = (pathCF as URL?)?.path ?? resolveProcessPath(pid: peerPID)

        let signingIdentifier = info[kSecCodeInfoIdentifier as String] as? String
        let teamIdentifier = info[kSecCodeInfoTeamIdentifier as String] as? String
        let rawFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let isAdHoc = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
        let isHardenedRuntime = (rawFlags & SecCodeSignatureFlags.runtime.rawValue) != 0

        let cdHashData = (info[kSecCodeInfoUnique as String] as? Data)
            ?? (info[kSecCodeInfoCdHashes as String] as? [Data])?.first
        let cdHashHex = cdHashData?.map { String(format: "%02x", $0) }.joined()

        let lineage = collectProcessLineage(startingAt: peerPID)
        let processName = lineage.first?.comm
            ?? resolveProcessPath(pid: peerPID).map { URL(fileURLWithPath: $0).lastPathComponent }
            ?? signingIdentifier
            ?? "pid-\(peerPID)"

        return IPCPeerContext(
            uid: peerUID,
            pid: peerPID,
            processName: processName,
            auditTokenData: auditTokenData,
            signingIdentifier: signingIdentifier,
            teamIdentifier: teamIdentifier,
            cdHashHex: cdHashHex,
            executablePath: resolvedPath,
            isAdHoc: isAdHoc,
            isHardenedRuntime: isHardenedRuntime,
            isAppleGenericSigned: isAppleGenericSigned,
            isDeveloperIDApplication: (DaemonService.requiresPairedIOS(signingIdentifier)
                || signingIdentifier == DaemonService.DesignStudioPairingScope.signingIdentifier) && isDeveloperIDApplication(code: secCode),
            parentLineage: lineage
        )
    }

    static func resolveProcessPath(pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = buffer.withUnsafeMutableBufferPointer { ptr -> Int32 in
            guard let base = ptr.baseAddress else { return 0 }
            return Darwin.proc_pidpath(pid, base, UInt32(ptr.count))
        }
        guard length > 0 else { return nil }
        let bytes = buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    static func collectProcessLineage(startingAt startPID: pid_t, maxDepth: Int = 16) -> [ProcessLineageEntry] {
        var result: [ProcessLineageEntry] = []
        var visited = Set<pid_t>()
        var currentPID = startPID

        for _ in 0..<maxDepth {
            guard currentPID > 0, !visited.contains(currentPID) else { break }
            visited.insert(currentPID)

            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
            let readBytes = withUnsafeMutablePointer(to: &info) { ptr in
                Darwin.proc_pidinfo(currentPID, PROC_PIDTBSDINFO, 0, ptr, size)
            }
            guard readBytes == size else { break }

            let comm = withUnsafeBytes(of: info.pbi_comm) { raw -> String in
                let bytes = raw.prefix(while: { $0 != 0 })
                return String(decoding: bytes, as: UTF8.self)
            }
            let execPath = resolveProcessPath(pid: currentPID) ?? comm
            result.append(
                ProcessLineageEntry(
                    pid: currentPID,
                    ppid: info.pbi_ppid,
                    uid: info.pbi_uid,
                    comm: comm,
                    executablePath: execPath
                )
            )
            if currentPID == 1 || info.pbi_ppid == 0 || Int32(bitPattern: info.pbi_ppid) == currentPID {
                break
            }
            currentPID = Int32(bitPattern: info.pbi_ppid)
        }
        return result
    }
}

/// Same-UID Unix Domain Socket server hosted by `KCSecretMac` (0700 dir, 0600 socket).
public final class UnixSocketIPCServer: @unchecked Sendable {
    public typealias RequestHandler = @Sendable (IPCRequestEnvelope, IPCPeerContext) -> IPCResponseEnvelope

    public let socketURL: URL
    private let handler: RequestHandler
    /// Invoked (at most once per connection) when the client closes or resets its socket while the request
    /// handler is still running, so long-lived approvals can be cancelled instead of issuing a leaked grant.
    private let onClientDisconnect: (@Sendable (IPCRequestEnvelope) -> Void)?
    private let queue = DispatchQueue(label: "io.kc-secret.ipc.server", attributes: .concurrent)
    private let stateLock = NSLock()
    private var listenFD: Int32 = -1
    private var isRunning = false

    public init(
        socketURL: URL = UnixSocketIPCConfig.defaultSocketURL(),
        onClientDisconnect: (@Sendable (IPCRequestEnvelope) -> Void)? = nil,
        handler: @escaping RequestHandler
    ) {
        self.socketURL = socketURL
        self.onClientDisconnect = onClientDisconnect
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

        try UnixSocketIPCConfig.verifySocketPathSecurity(at: socketURL)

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
        try UnixSocketIPCConfig.verifySocketPathSecurity(at: socketURL)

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
        defer {
            // Wakes the disconnect monitor and lets the peer observe EOF immediately.
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var receiveTimeout = timeval(tv_sec: 30, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &receiveTimeout, socklen_t(MemoryLayout<timeval>.size))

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
            let monitor = ClientDisconnectMonitor(fd: fd) { [onClientDisconnect] in
                onClientDisconnect?(request)
            }
            defer { monitor?.stop() }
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
            var sendTimeout = timeval(tv_sec: 60, tv_usec: 0)
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, socklen_t(MemoryLayout<timeval>.size))
            try? UnixSocketIPCConfig.writeFrame(encoded, to: fd)
        }
    }
}

/// Watches a connected socket for EOF / hangup / reset on a lightweight thread while a request is being handled.
/// Operates on a `dup`ed descriptor so it never touches the connection's own fd lifetime.
final class ClientDisconnectMonitor: @unchecked Sendable {
    private let lock = NSLock()
    private var stopped = false
    private let watchFD: Int32
    private let onDisconnect: @Sendable () -> Void

    init?(fd: Int32, pollIntervalMillis: Int32 = 100, onDisconnect: @escaping @Sendable () -> Void) {
        let dupFD = Darwin.dup(fd)
        guard dupFD >= 0 else { return nil }
        self.watchFD = dupFD
        self.onDisconnect = onDisconnect
        Thread.detachNewThread { [self] in
            run(pollIntervalMillis: pollIntervalMillis)
        }
    }

    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
    }

    private var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func run(pollIntervalMillis: Int32) {
        defer { Darwin.close(watchFD) }
        while !isStopped {
            var pfd = pollfd(fd: watchFD, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, pollIntervalMillis)
            if ready < 0 {
                if errno == EINTR { continue }
                return
            }
            if ready == 0 { continue }

            var disconnected = (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0
            if !disconnected, (pfd.revents & Int16(POLLIN)) != 0 {
                var byte: UInt8 = 0
                let n = Darwin.recv(watchFD, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
                if n == 0 {
                    disconnected = true
                } else if n > 0 {
                    // Unexpected pipelined bytes: not a disconnect; avoid a hot loop.
                    Thread.sleep(forTimeInterval: Double(pollIntervalMillis) / 1000)
                } else if errno != EAGAIN && errno != EINTR {
                    disconnected = true
                }
            }
            if disconnected {
                // `stop()` is set before the connection is shut down, so a server-side close never fires this.
                if !isStopped { onDisconnect() }
                return
            }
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
    public let expectedServerSigningIdentifier: String?
    public let expectedServerTeamIdentifier: String?
    public let allowAdHocServer: Bool

    public init(
        socketURL: URL = UnixSocketIPCConfig.defaultSocketURL(),
        timeoutSeconds: Int = 150,
        expectedServerSigningIdentifier: String? = nil,
        expectedServerTeamIdentifier: String? = nil,
        allowAdHocServer: Bool = true
    ) {
        self.socketURL = socketURL
        self.timeoutSeconds = timeoutSeconds
        self.expectedServerSigningIdentifier = expectedServerSigningIdentifier
        self.expectedServerTeamIdentifier = expectedServerTeamIdentifier
        self.allowAdHocServer = allowAdHocServer
    }

    public func isDaemonReachable() -> Bool {
        guard FileManager.default.fileExists(atPath: socketURL.path) else {
            return false
        }
        guard (try? UnixSocketIPCConfig.verifySocketPathSecurity(at: socketURL)) != nil else {
            return false
        }
        guard let response = try? send(IPCRequestEnvelope(method: .ping)) else {
            return false
        }
        return response.ok
    }

    public func effectiveReceiveTimeoutSeconds(for method: IPCMethod) -> Int {
        switch method {
        case .runWithBroker, .execWithLease:
            return max(timeoutSeconds, Self.resolveBrokerExecutionTimeoutSeconds())
        default:
            return timeoutSeconds
        }
    }

    private static func resolveBrokerExecutionTimeoutSeconds() -> Int {
        let value = ProcessInfo.processInfo.environment["KC_SECRET_RUN_TIMEOUT_SECONDS"].flatMap(Int.init) ?? 1800
        return min(max(value, 60), 7200)
    }

    public func send(_ request: IPCRequestEnvelope) throws -> IPCResponseEnvelope {
        try send(request, remoteAuth: nil)
    }

    func send(_ request: IPCRequestEnvelope, remoteAuth: RemoteAuthCancellation?) throws -> IPCResponseEnvelope {
        try UnixSocketIPCConfig.verifySocketPathSecurity(at: socketURL)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw UnixSocketIPCError.connectFailed(errno: errno, message: String(cString: strerror(errno)))
        }
        defer { Darwin.close(fd) }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var receiveTimeout = timeval(tv_sec: effectiveReceiveTimeoutSeconds(for: request.method), tv_usec: 0)
        var sendTimeout = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &receiveTimeout, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, socklen_t(MemoryLayout<timeval>.size))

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

        try remoteAuth?.attach(fd)
        defer { remoteAuth?.detach() }

        // Mutual authentication: verify the listening daemon's kernel-attested LOCAL_PEERTOKEN and SecCode identity
        // while the server connection is live, before transmitting any request frame.
        let serverPeer = try UnixSocketIPCConfig.inspectPeer(fd: fd)
        if remoteAuth != nil, !RemoteAuthBroker.trustsServer(serverPeer) {
            throw UnixSocketIPCError.peerSignatureRejected("RemoteSudo server identity mismatch.")
        }
        if !allowAdHocServer && serverPeer.isAdHoc {
            throw UnixSocketIPCError.peerSignatureRejected("Ad-hoc server binary is not permitted.")
        }
        if let expectedTeam = expectedServerTeamIdentifier,
           serverPeer.teamIdentifier != expectedTeam {
            throw UnixSocketIPCError.peerSignatureRejected(
                "Server Team ID mismatch: expected \(expectedTeam), got \(serverPeer.teamIdentifier ?? "none")"
            )
        }
        if let expectedSign = expectedServerSigningIdentifier,
           serverPeer.signingIdentifier != expectedSign {
            throw UnixSocketIPCError.peerSignatureRejected(
                "Server signing identifier mismatch: expected \(expectedSign), got \(serverPeer.signingIdentifier ?? "none")"
            )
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

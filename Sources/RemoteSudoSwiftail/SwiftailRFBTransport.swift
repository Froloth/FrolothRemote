import Foundation
import RFBKit
import Swiftail

/// Minimal byte-stream abstraction over `Swiftail.TailnetConnection` so transport adapters,
/// sealed-frame clients, and loopback forwarders can be unit-tested without a live tailnet.
public protocol SwiftailByteConnection: Sendable {
    func readBytes(upTo maximumLength: Int) async throws -> [UInt8]?
    func writeBytes(_ bytes: [UInt8]) async throws
    func finishWritingBytes() async throws
    func closeConnection() async
    func abortConnection() async
}

extension TailnetConnection: SwiftailByteConnection {
    public func readBytes(upTo maximumLength: Int) async throws -> [UInt8]? {
        try await read(upTo: maximumLength)
    }

    public func writeBytes(_ bytes: [UInt8]) async throws {
        try await write(bytes)
    }

    public func finishWritingBytes() async throws {
        try await finishWriting()
    }

    public func closeConnection() async {
        await close()
    }

    public func abortConnection() async {
        await abort()
    }
}

/// `RFBTransport` backed by an in-process `Swiftail.TailnetNode` TCP connection.
///
/// Allows `RFBClient` and `RFBServerProbe` to connect directly to a Mac over Swiftail
/// without requiring the system Tailscale VPN app or a Network Extension.
public final class SwiftailRFBTransport: RFBTransport, @unchecked Sendable {
    public typealias Dialer = @Sendable (_ host: String, _ port: UInt16) async throws -> any SwiftailByteConnection

    private let host: String
    private let port: UInt16
    private let connectTimeoutSeconds: TimeInterval
    private let dial: Dialer

    private let lock = NSLock()
    private var connection: (any SwiftailByteConnection)?
    private var isClosed = false
    /// Serializes outbound `writeBytes` calls so concurrent RFB input and framebuffer update
    /// requests never trigger `TailnetConnection`'s `ConnectionError.concurrentUse`.
    private var isWriting = false
    private var writeWaiters: [CheckedContinuation<Void, Never>] = []

    public convenience init(
        node: TailnetNode,
        host: String,
        port: UInt16 = 5900,
        connectTimeoutSeconds: TimeInterval = 15
    ) {
        self.init(
            host: host,
            port: port,
            connectTimeoutSeconds: connectTimeoutSeconds,
            dial: { targetHost, targetPort in
                try await node.connect(to: targetHost, port: targetPort)
            }
        )
    }

    public init(
        host: String,
        port: UInt16 = 5900,
        connectTimeoutSeconds: TimeInterval = 15,
        dial: @escaping Dialer
    ) {
        self.host = host
        self.port = port
        self.connectTimeoutSeconds = connectTimeoutSeconds
        self.dial = dial
    }

    public func connect() async throws {
        let alreadyConnected: Bool = try lock.withLock {
            if isClosed { throw RFBError.connectionClosed }
            return connection != nil
        }
        if alreadyConnected { return }

        let opened: any SwiftailByteConnection
        do {
            opened = try await withThrowingTaskGroup(of: (any SwiftailByteConnection).self) { group in
                let dial = self.dial
                let host = self.host
                let port = self.port
                let timeout = self.connectTimeoutSeconds

                group.addTask {
                    try await dial(host, port)
                }
                group.addTask {
                    try await Task.sleep(for: .seconds(timeout))
                    throw RFBError.connectionTimeout
                }
                defer { group.cancelAll() }
                guard let first = try await group.next() else {
                    throw RFBError.connectionClosed
                }
                return first
            }
        } catch {
            throw Self.mapError(error)
        }

        let closedWhileConnecting: Bool = lock.withLock {
            if isClosed { return true }
            connection = opened
            return false
        }
        if closedWhileConnecting {
            await opened.closeConnection()
            throw RFBError.connectionClosed
        }
    }

    public func readChunk(maxBytes: Int) async throws -> Data {
        guard let active = activeConnection() else {
            throw RFBError.connectionClosed
        }
        let limit = max(1, maxBytes)
        do {
            guard let bytes = try await active.readBytes(upTo: limit) else {
                throw RFBError.unexpectedEOF
            }
            return Data(bytes)
        } catch {
            throw Self.mapError(error)
        }
    }

    public func write(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        await acquireWriteTurn()
        defer { releaseWriteTurn() }

        guard let active = activeConnection() else {
            throw RFBError.connectionClosed
        }
        do {
            try await active.writeBytes([UInt8](data))
        } catch {
            throw Self.mapError(error)
        }
    }

    public func close() async {
        let (active, waiters): ((any SwiftailByteConnection)?, [CheckedContinuation<Void, Never>]) = lock.withLock {
            isClosed = true
            let current = connection
            connection = nil
            let pending = writeWaiters
            writeWaiters.removeAll()
            return (current, pending)
        }
        for waiter in waiters {
            waiter.resume()
        }
        if let active {
            await active.closeConnection()
        }
    }

    private func acquireWriteTurn() async {
        let acquiredImmediately: Bool = lock.withLock {
            if !isWriting || isClosed {
                isWriting = !isClosed
                return true
            }
            return false
        }
        if acquiredImmediately { return }

        await withCheckedContinuation { continuation in
            let resumeNow: Bool = lock.withLock {
                if !isWriting || isClosed {
                    isWriting = !isClosed
                    return true
                }
                writeWaiters.append(continuation)
                return false
            }
            if resumeNow {
                continuation.resume()
            }
        }
    }

    private func releaseWriteTurn() {
        let nextWaiter: CheckedContinuation<Void, Never>? = lock.withLock {
            if !writeWaiters.isEmpty {
                return writeWaiters.removeFirst()
            }
            isWriting = false
            return nil
        }
        nextWaiter?.resume()
    }

    private func activeConnection() -> (any SwiftailByteConnection)? {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return nil }
        return connection
    }

    public static func mapError(_ error: any Error) -> any Error {
        if error is RFBError || error is CancellationError {
            return error
        }
        if let connError = error as? ConnectionError {
            switch connError {
            case .timedOut:
                return RFBError.connectionTimeout
            case .refused:
                return RFBError.transportError("Connection refused by peer (ECONNREFUSED)")
            case .unknownHost:
                return RFBError.transportError("Peer not found on Swiftail tailnet (no route)")
            case .notRunning:
                return RFBError.transportError("Swiftail tailnet node is not running")
            case .closed, .reset, .peerRemoved:
                return RFBError.connectionClosed
            case .cancelled:
                return CancellationError()
            case .limitReached:
                return RFBError.transportError("Swiftail connection limit reached")
            case .addressInUse:
                return RFBError.transportError("Swiftail address in use")
            case .concurrentUse:
                return RFBError.transportError("Concurrent Swiftail stream access")
            case let .invalidConfiguration(reason):
                return RFBError.transportError("Invalid Swiftail configuration: \(reason)")
            }
        }
        return RFBError.transportError(error.localizedDescription)
    }
}

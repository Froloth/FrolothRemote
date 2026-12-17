import Foundation
import Network
import OSLog
import Swiftail

/// Relays raw TCP streams between an authenticated `Swiftail` tailnet listener and a local
/// `127.0.0.1:<loopbackPort>` service (such as macOS Screen Sharing on port 5900 or
/// `DisplayControl` on port 49583) without injecting framing tokens.
public final class SwiftailTCPForwarder: @unchecked Sendable {
    private static let log = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "SwiftailForwarder")

    public let tailnetPort: UInt16
    public let loopbackPort: UInt16

    private let node: TailnetNode
    private let requireWhoIs: Bool
    private let maxConcurrentConnections: Int
    private let isAllowed: @Sendable () -> Bool

    private let lock = NSLock()
    private var listener: TailnetListener?
    private var acceptTask: Task<Void, Never>?
    private var activeCount = 0

    public init(
        node: TailnetNode,
        tailnetPort: UInt16,
        loopbackPort: UInt16,
        requireWhoIs: Bool = true,
        maxConcurrentConnections: Int = 16,
        isAllowed: @escaping @Sendable () -> Bool = { true }
    ) {
        self.node = node
        self.tailnetPort = tailnetPort
        self.loopbackPort = loopbackPort
        self.requireWhoIs = requireWhoIs
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
        self.isAllowed = isAllowed
    }

    public func start() async throws {
        let alreadyStarted = lock.withLock { acceptTask != nil }
        if alreadyStarted { return }

        let createdListener = try await node.listen(port: tailnetPort)

        let task = Task { [weak self] in
            guard let self else {
                await createdListener.close()
                return
            }
            await withDiscardingTaskGroup { group in
                for await incoming in createdListener {
                    guard !Task.isCancelled else {
                        await incoming.abort()
                        break
                    }
                    guard self.isAllowed() else {
                        Self.log.notice("Rejected Swiftail port \(self.tailnetPort, privacy: .public) connection: forwarding disabled")
                        await incoming.abort()
                        continue
                    }
                    guard self.reserveSlot() else {
                        Self.log.warning("Rejected Swiftail port \(self.tailnetPort, privacy: .public) connection: concurrency limit reached")
                        await incoming.abort()
                        continue
                    }
                    group.addTask { [weak self] in
                        guard let self else {
                            await incoming.abort()
                            return
                        }
                        defer { self.releaseSlot() }
                        await self.handle(incoming)
                    }
                }
            }
        }

        lock.withLock {
            listener = createdListener
            acceptTask = task
        }
        Self.log.info("Forwarding Swiftail port \(self.tailnetPort, privacy: .public) -> 127.0.0.1:\(self.loopbackPort, privacy: .public)")
    }

    public func stop() {
        let oldListener: TailnetListener?
        let oldTask: Task<Void, Never>?
        lock.lock()
        oldListener = listener
        oldTask = acceptTask
        listener = nil
        acceptTask = nil
        lock.unlock()

        oldTask?.cancel()
        if let oldListener {
            Task { await oldListener.close() }
        }
    }

    private func handle(_ connection: TailnetConnection) async {
        var peerLabel = "peer"
        var peerStableID: String?
        if let peer = await node.whoIs(connection.remoteEndpoint.address) {
            peerLabel = peer.computedName.isEmpty ? peer.name : peer.computedName
            peerStableID = peer.stableID
        } else if requireWhoIs {
            Self.log.warning("Rejected unverified Swiftail peer on port \(self.tailnetPort, privacy: .public)")
            await connection.abort()
            return
        }

        let startPath = await peerPathDescription(stableID: peerStableID)
        let started = ContinuousClock.now
        Self.log.notice("Swiftail port \(self.tailnetPort, privacy: .public) accepted from \(peerLabel, privacy: .public) via \(startPath, privacy: .public)")

        do {
            let stats = try await SwiftailLoopbackRelay.relay(
                tailnet: connection,
                toLoopbackPort: loopbackPort
            )
            let elapsedMs = max(1, Int((ContinuousClock.now - started) / .milliseconds(1)))
            let endPath = await peerPathDescription(stableID: peerStableID)
            let kbps = Int((Double(stats.toTailnetBytes) / 1024.0) / (Double(elapsedMs) / 1000.0))
            Self.log.notice("Swiftail port \(self.tailnetPort, privacy: .public) closed (\(peerLabel, privacy: .public), path=\(endPath, privacy: .public), \(elapsedMs, privacy: .public)ms, tx=\(stats.toTailnetBytes, privacy: .public)B, \(kbps, privacy: .public)KB/s)")
        } catch {
            let elapsedMs = max(1, Int((ContinuousClock.now - started) / .milliseconds(1)))
            let endPath = await peerPathDescription(stableID: peerStableID)
            Self.log.notice("Swiftail port \(self.tailnetPort, privacy: .public) ended (\(peerLabel, privacy: .public), path=\(endPath, privacy: .public), \(elapsedMs, privacy: .public)ms): \(error.localizedDescription, privacy: .public)")
        }
    }

    private func peerPathDescription(stableID: String?) async -> String {
        guard let stableID, !stableID.isEmpty,
              let path = await node.path(toPeerWithStableID: stableID) else {
            return "unknown"
        }
        switch path {
        case .direct:
            return "direct"
        case let .relayed(region):
            return "relayed(\(region))"
        }
    }

    private func reserveSlot() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard activeCount < maxConcurrentConnections else { return false }
        activeCount += 1
        return true
    }

    private func releaseSlot() {
        lock.lock()
        activeCount = max(0, activeCount - 1)
        lock.unlock()
    }
}

/// Pure bidirectional byte relay between a `SwiftailByteConnection` and a local `127.0.0.1:<port>` TCP listener.
public enum SwiftailLoopbackRelay {
    /// 32 KiB matches Swiftail's own netstack benchmark chunking, avoiding 256 KiB unpaced UDP bursts
    /// that trigger tail-packet drops and RTO collapses on wireless/DERP links.
    private static let chunkSize = 32_768

    public struct Stats: Sendable, Equatable {
        public let toTailnetBytes: Int
        public let toLoopbackBytes: Int
    }

    @discardableResult
    public static func relay(
        tailnet: any SwiftailByteConnection,
        toLoopbackPort port: UInt16,
        connectTimeoutSeconds: TimeInterval = 5
    ) async throws -> Stats {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            await tailnet.abortConnection()
            throw ConnectionError.invalidConfiguration("Invalid loopback port \(port)")
        }

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.enableKeepalive = true
        let params = NWParameters(tls: nil, tcp: tcpOptions)
        let loopback = NWConnection(host: .ipv4(.loopback), port: nwPort, using: params)
        let queue = DispatchQueue(label: "dev.oozoofrog.RemoteSudo.swiftail.loopback.\(port)")

        do {
            try await waitUntilReady(loopback, queue: queue, timeoutSeconds: connectTimeoutSeconds)
        } catch {
            loopback.forceCancel()
            await tailnet.abortConnection()
            throw error
        }

        var cleanlyClosed = false
        var toTailnetTotal = 0
        var toLoopbackTotal = 0
        do {
            try await withThrowingTaskGroup(of: (Bool, Int).self) { group in
                group.addTask {
                    var count = 0
                    while !Task.isCancelled {
                        guard let bytes = try await tailnet.readBytes(upTo: chunkSize) else {
                            try await sendFinalEOF(on: loopback)
                            return (false, count)
                        }
                        if !bytes.isEmpty {
                            count &+= bytes.count
                            try await send(Data(bytes), on: loopback)
                        }
                    }
                    return (false, count)
                }
                group.addTask {
                    var count = 0
                    while !Task.isCancelled {
                        guard let chunk = try await receiveChunk(from: loopback, maxBytes: chunkSize) else {
                            try? await tailnet.finishWritingBytes()
                            return (true, count)
                        }
                        if !chunk.isEmpty {
                            count &+= chunk.count
                            try await tailnet.writeBytes([UInt8](chunk))
                        }
                    }
                    return (true, count)
                }
                for try await (isToTailnet, bytes) in group {
                    if isToTailnet {
                        toTailnetTotal &+= bytes
                    } else {
                        toLoopbackTotal &+= bytes
                    }
                }
            }
            cleanlyClosed = true
        } catch {
            loopback.forceCancel()
            await tailnet.abortConnection()
            throw error
        }

        if cleanlyClosed {
            loopback.cancel()
            await tailnet.closeConnection()
        }
        return Stats(toTailnetBytes: toTailnetTotal, toLoopbackBytes: toLoopbackTotal)
    }

    private static func waitUntilReady(
        _ connection: NWConnection,
        queue: DispatchQueue,
        timeoutSeconds: TimeInterval
    ) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            final class ResumeGate: @unchecked Sendable {
                private let lock = NSLock()
                private var resumed = false
                func claim() -> Bool {
                    lock.lock()
                    defer { lock.unlock() }
                    guard !resumed else { return false }
                    resumed = true
                    return true
                }
            }

            let gate = ResumeGate()
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if gate.claim() {
                        connection.stateUpdateHandler = nil
                        continuation.resume()
                    }
                case let .failed(error), let .waiting(error):
                    if gate.claim() {
                        connection.stateUpdateHandler = nil
                        connection.forceCancel()
                        continuation.resume(throwing: error)
                    }
                case .cancelled:
                    if gate.claim() {
                        connection.stateUpdateHandler = nil
                        continuation.resume(throwing: ConnectionError.closed)
                    }
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if gate.claim() {
                    connection.stateUpdateHandler = nil
                    connection.forceCancel()
                    continuation.resume(throwing: ConnectionError.timedOut)
                }
            }
        }
    }

    private static func send(_ data: Data, on connection: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            })
        }
    }

    private static func sendFinalEOF(on connection: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            })
        }
    }

    private static func receiveChunk(from connection: NWConnection, maxBytes: Int) async throws -> Data? {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, any Error>) in
            connection.receive(minimumIncompleteLength: 1, maximumLength: maxBytes) { data, _, isComplete, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let data, !data.isEmpty {
                    continuation.resume(returning: data)
                } else if isComplete {
                    continuation.resume(returning: nil)
                } else {
                    continuation.resume(returning: Data())
                }
            }
        }
    }
}

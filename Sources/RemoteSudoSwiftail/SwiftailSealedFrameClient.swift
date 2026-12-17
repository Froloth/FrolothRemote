import Foundation
import KcSecretProtocol
import Swiftail

/// Sends length-prefixed `PairingKeyExchange` frames over an in-process `Swiftail.TailnetNode`
/// so signed requests such as `DisplayControl` work without the system Tailscale VPN app.
public enum SwiftailSealedFrameClient {
    public typealias Dialer = @Sendable (_ host: String, _ port: UInt16) async throws -> any SwiftailByteConnection

    public static func send(
        _ frame: Data,
        host: String,
        port: UInt16,
        via node: TailnetNode,
        connectTimeout: TimeInterval = 5,
        replyTimeout: TimeInterval = 8
    ) async throws -> Data {
        try await send(
            frame,
            host: host,
            port: port,
            connectTimeout: connectTimeout,
            replyTimeout: replyTimeout,
            dial: { targetHost, targetPort in
                try await node.connect(to: targetHost, port: targetPort)
            }
        )
    }

    public static func send(
        _ frame: Data,
        host: String,
        port: UInt16,
        connectTimeout: TimeInterval = 5,
        replyTimeout: TimeInterval = 8,
        dial: @escaping Dialer
    ) async throws -> Data {
        let connection = try await withThrowingTaskGroup(of: (any SwiftailByteConnection).self) { group in
            group.addTask { try await dial(host, port) }
            group.addTask {
                try await Task.sleep(for: .seconds(connectTimeout))
                throw PairingKeyExchangeError.timedOut
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else {
                throw PairingKeyExchangeError.noReachableHost
            }
            return first
        }

        do {
            let reply = try await withThrowingTaskGroup(of: Data.self) { group in
                group.addTask {
                    try await connection.writeBytes([UInt8](frame))
                    try? await connection.finishWritingBytes()

                    let header = try await readExactly(4, from: connection)
                    let length = try PairingKeyExchange.frameLength(header)
                    return try await readExactly(length, from: connection)
                }
                group.addTask {
                    try await Task.sleep(for: .seconds(replyTimeout))
                    await connection.abortConnection()
                    throw PairingKeyExchangeError.timedOut
                }
                defer { group.cancelAll() }
                guard let first = try await group.next() else {
                    throw PairingKeyExchangeError.malformedFrame
                }
                return first
            }
            await connection.closeConnection()
            return reply
        } catch {
            await connection.abortConnection()
            if error is PairingKeyExchangeError || error is CancellationError {
                throw error
            }
            if let connError = error as? ConnectionError {
                switch connError {
                case .timedOut:
                    throw PairingKeyExchangeError.timedOut
                case .unknownHost, .notRunning, .refused:
                    throw PairingKeyExchangeError.noReachableHost
                default:
                    throw PairingKeyExchangeError.malformedFrame
                }
            }
            throw error
        }
    }

    private static func readExactly(
        _ count: Int,
        from connection: any SwiftailByteConnection
    ) async throws -> Data {
        var collected = Data()
        collected.reserveCapacity(count)
        while collected.count < count {
            let remaining = count - collected.count
            guard let chunk = try await connection.readBytes(upTo: remaining), !chunk.isEmpty else {
                throw PairingKeyExchangeError.malformedFrame
            }
            collected.append(contentsOf: chunk)
        }
        return collected
    }
}

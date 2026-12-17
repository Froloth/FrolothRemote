import Foundation
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import Network
import RFBKit
import RemoteSudoSwiftail
import Swiftail
import Testing

/// Deterministic in-memory `SwiftailByteConnection` for unit-testing RFB, DisplayControl, and loopback relay.
private actor MockSwiftailByteConnection: SwiftailByteConnection {
    private var inbound: [[UInt8]]
    private(set) var written: [UInt8] = []
    private(set) var didFinishWriting = false
    private(set) var didClose = false
    private(set) var didAbort = false
    private var readWaiters: [CheckedContinuation<[UInt8]?, Never>] = []

    init(inboundChunks: [[UInt8]] = []) {
        self.inbound = inboundChunks
    }

    func enqueueInbound(_ chunk: [UInt8]?) {
        if !readWaiters.isEmpty {
            let waiter = readWaiters.removeFirst()
            waiter.resume(returning: chunk)
            return
        }
        if let chunk {
            inbound.append(chunk)
        } else {
            didClose = true
        }
    }

    func readBytes(upTo maximumLength: Int) async throws -> [UInt8]? {
        if !inbound.isEmpty {
            var first = inbound.removeFirst()
            if first.count > maximumLength {
                let prefix = Array(first.prefix(maximumLength))
                first.removeFirst(maximumLength)
                inbound.insert(first, at: 0)
                return prefix
            }
            return first
        }
        if didClose || didAbort { return nil }
        return await withCheckedContinuation { continuation in
            readWaiters.append(continuation)
        }
    }

    func writeBytes(_ bytes: [UInt8]) async throws {
        if didAbort { throw ConnectionError.closed }
        written.append(contentsOf: bytes)
    }

    func finishWritingBytes() async throws {
        didFinishWriting = true
    }

    func closeConnection() async {
        didClose = true
        let waiters = readWaiters
        readWaiters.removeAll()
        for waiter in waiters { waiter.resume(returning: nil) }
    }

    func abortConnection() async {
        didAbort = true
        let waiters = readWaiters
        readWaiters.removeAll()
        for waiter in waiters { waiter.resume(returning: nil) }
    }

    func snapshotWritten() -> Data { Data(written) }
}

@Suite("Swiftail RFB, DisplayControl & Endpoint Bridge")
struct SwiftailRFBBridgeTests {
    @Test("RFBServerProbe completes RFB 3.8 handshake over SwiftailRFBTransport")
    func rfbProbeOverSwiftailTransport() async throws {
        let banner = Array("RFB 003.889\n".utf8)
        let securityOffer: [UInt8] = [1, RFBSecurityType.appleDH.rawValue]
        let mock = MockSwiftailByteConnection(inboundChunks: [banner, securityOffer])

        let transport = SwiftailRFBTransport(host: "100.88.1.2", port: 5900) { host, port in
            #expect(host == "100.88.1.2")
            #expect(port == 5900)
            return mock
        }

        let result = try await RFBServerProbe.probe(transport: transport, host: "100.88.1.2", port: 5900)
        #expect(result.protocolBanner == "RFB 003.889")
        #expect(result.supportsAppleARD == true)
        #expect(result.isTailscaleHost == true)
        let sent = await mock.snapshotWritten()
        #expect(sent == RFBProtocolVersion.v3_8.wireData)
    }

    @Test("SwiftailRFBTransport maps Swiftail ConnectionError to RFBError accurately")
    func rfbTransportErrorMapping() {
        let timedOut = SwiftailRFBTransport.mapError(ConnectionError.timedOut) as? RFBError
        #expect(timedOut == .connectionTimeout)

        let closed = SwiftailRFBTransport.mapError(ConnectionError.reset) as? RFBError
        #expect(closed == .connectionClosed)

        if case let RFBError.transportError(reason)? = SwiftailRFBTransport.mapError(ConnectionError.refused) as? RFBError {
            #expect(reason.lowercased().contains("refused"))
        } else {
            Issue.record("Expected transportError(refused) for ConnectionError.refused")
        }

        #expect(SwiftailRFBTransport.mapError(ConnectionError.cancelled) is CancellationError)
    }

    @Test("SwiftailSealedFrameClient round-trips 4-byte length-prefixed DisplayControl frame")
    func sealedFrameClientRoundTrip() async throws {
        let requestBody = Data("{\"hello\":\"display\"}".utf8)
        let replyBody = Data("{\"status\":\"ok\"}".utf8)
        let requestFrame = try PairingKeyExchange.frame(requestBody)
        let replyFrame = try PairingKeyExchange.frame(replyBody)
        // Split reply frame into 2 chunks to verify exact length reassembly.
        let chunk1 = Array(replyFrame.prefix(3))
        let chunk2 = Array(replyFrame.dropFirst(3))
        let mock = MockSwiftailByteConnection(inboundChunks: [chunk1, chunk2])

        let reply = try await SwiftailSealedFrameClient.send(
            requestFrame,
            host: "remotesudo-mac.example.ts.net",
            port: DisplayControl.port
        ) { _, _ in
            mock
        }

        #expect(reply == replyBody)
        let sent = await mock.snapshotWritten()
        #expect(sent == requestFrame)
    }

    @Test("MacRemoteEndpointInspector prioritizes Swiftail IPv4 ahead of system Tailscale.app IPs")
    func endpointInspectorPrioritizesSwiftailIPs() {
        let merged = MacRemoteEndpointInspector.mergeTailscaleIPs(
            swiftailIPs: ["100.99.10.20", "fd7a:115c:a1e0::1", "192.168.1.5"],
            systemIPs: ["100.64.0.1", "100.99.10.20", "192.168.1.10"]
        )
        #expect(merged == ["100.99.10.20", "100.64.0.1", "fd7a:115c:a1e0::1"])

        let meta = RemoteEndpointMetadata(
            deviceClass: "mac",
            tailscaleIPs: merged,
            magicDNSName: "remotesudo-mac.example.ts.net",
            localHostName: "mac-mini.local",
            rfbPort: 5900,
            screenSharingEnabled: true
        )
        #expect(meta.preferredHost == "100.99.10.20")
    }

    @Test("SwiftailLoopbackRelay forwards bytes bidirectionally to a 127.0.0.1 echo listener")
    func loopbackRelayBidirectionalEcho() async throws {
        let queue = DispatchQueue(label: "test.swiftail.echo")
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, _ in
                if let data {
                    conn.send(content: data, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                        conn.cancel()
                    })
                } else {
                    conn.cancel()
                }
            }
        }

        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    listener.stateUpdateHandler = nil
                    continuation.resume(returning: listener.port!.rawValue)
                case let .failed(error):
                    listener.stateUpdateHandler = nil
                    continuation.resume(throwing: error)
                default:
                    break
                }
            }
            listener.start(queue: queue)
        }
        defer { listener.cancel() }

        let payload = Array("RFB 003.889\n".utf8)
        let mock = MockSwiftailByteConnection(inboundChunks: [payload])
        Task {
            try? await Task.sleep(for: .milliseconds(100))
            await mock.enqueueInbound(nil)
        }

        try await SwiftailLoopbackRelay.relay(tailnet: mock, toLoopbackPort: port, connectTimeoutSeconds: 3)
        let echoed = await mock.snapshotWritten()
        #expect(echoed == Data(payload))
    }

    @Test("SwiftailIdentityCheck distinguishes unregistered MachineKey-only identity from registered NodeKey")
    func identityCheckDetectsRegisteredNodeKey() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("swiftail-id-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try SwiftailIdentityCheck.prepareStateDirectory(dir)

        #expect(SwiftailIdentityCheck.hasRegisteredNodeKey(in: dir) == false)

        let idFile = dir.appendingPathComponent("identity.json")
        try Data("{\"MachineKey\":\"privkey:abc\",\"NLKey\":\"nlpriv:def\"}".utf8).write(to: idFile)
        #expect(SwiftailIdentityCheck.hasRegisteredNodeKey(in: dir) == false)

        try Data("{\"MachineKey\":\"privkey:abc\",\"NodeKey\":\"privkey:123\",\"NLKey\":\"nlpriv:def\"}".utf8).write(to: idFile)
        #expect(SwiftailIdentityCheck.hasRegisteredNodeKey(in: dir) == true)

        let fresh = SwiftailClientSnapshot(
            state: .needsLogin,
            loginURL: URL(string: "https://login.tailscale.com/a/test"),
            loginURLIssuedAt: Date()
        )
        #expect(fresh.isLoginURLStale() == false)

        let expired = SwiftailClientSnapshot(
            state: .needsLogin,
            loginURL: URL(string: "https://login.tailscale.com/a/test"),
            loginURLIssuedAt: Date().addingTimeInterval(-360)
        )
        #expect(expired.isLoginURLStale() == true)
    }

    @Test("SwiftailRFBTransport serializes concurrent writes to avoid ConnectionError.concurrentUse")
    func rfbTransportSerializesConcurrentWrites() async throws {
        actor StrictSingleWriterConnection: SwiftailByteConnection {
            private var activeWriters = 0
            private(set) var totalBytes = 0

            func readBytes(upTo maximumLength: Int) async throws -> [UInt8]? { nil }
            func writeBytes(_ bytes: [UInt8]) async throws {
                if activeWriters > 0 { throw ConnectionError.concurrentUse }
                activeWriters += 1
                defer { activeWriters -= 1 }
                try await Task.sleep(for: .milliseconds(5))
                totalBytes += bytes.count
            }
            func finishWritingBytes() async throws {}
            func closeConnection() async {}
            func abortConnection() async {}
        }

        let strict = StrictSingleWriterConnection()
        let transport = SwiftailRFBTransport(host: "100.112.88.120", port: 5900) { _, _ in strict }
        try await transport.connect()

        try await withThrowingTaskGroup(of: Void.self) { group in
            for i in 0..<8 {
                group.addTask {
                    try await transport.write(Data(repeating: UInt8(i), count: 16))
                }
            }
            try await group.waitForAll()
        }

        #expect(await strict.totalBytes == 128)
        await transport.close()
    }

    @Test("DisplayControl.Mode.recommendedRemoteMode prefers non-HiDPI mode at target width and highest Hz")
    func recommendedRemoteModeSelection() {
        let options = [
            DisplayControl.Mode(id: 1, width: 1280, height: 720, pixelWidth: 2560, pixelHeight: 1440, hz: 60),
            DisplayControl.Mode(id: 2, width: 1280, height: 720, pixelWidth: 1280, pixelHeight: 720, hz: 30),
            DisplayControl.Mode(id: 3, width: 1280, height: 720, pixelWidth: 1280, pixelHeight: 720, hz: 60),
            DisplayControl.Mode(id: 4, width: 1920, height: 1080, pixelWidth: 3840, pixelHeight: 2160, hz: 60),
            DisplayControl.Mode(id: 5, width: 1920, height: 1080, pixelWidth: 1920, pixelHeight: 1080, hz: 60),
            DisplayControl.Mode(id: 6, width: 3840, height: 2160, pixelWidth: 3840, pixelHeight: 2160, hz: 60),
        ]

        let hd = DisplayControl.Mode.recommendedRemoteMode(in: options, targetWidth: 1280)
        #expect(hd?.id == 3)
        #expect(hd?.isHiDPI == false)

        let fhd = DisplayControl.Mode.recommendedRemoteMode(in: options, targetWidth: 1920)
        #expect(fhd?.id == 5)
        #expect(fhd?.isHiDPI == false)
    }
}

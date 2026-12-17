import Darwin
import Foundation
@testable import KcSecretCore
@testable import KcSecretMacRuntime
import KcSecretProtocol
import Testing

@Suite("Single-use remote approval from CLI and MCP")
struct RemoteAuthCLIMCPTests {
    private let digest = String(repeating: "ab", count: 32)
    private var args: [String] {
        ["auth", "request", "--method", "pair_qr", "--service", "Studio", "--action", "Link phone",
         "--comparison-code", "002481", "--ttl", "90", "--json"]
    }
    private var fields: [String: Any] {
        ["method": "pair_qr", "service": "Studio", "action": "Link phone",
         "comparisonCode": "002481", "challengeSHA256": digest, "ttlSeconds": 90]
    }

    private final class Client: DaemonIPCClient, @unchecked Sendable {
        private let lock = NSLock()
        private var log: [IPCRequestEnvelope] = []
        private let respond: @Sendable (IPCRequestEnvelope) -> IPCResponseEnvelope
        var requests: [IPCRequestEnvelope] { lock.withLock { log } }

        init(_ respond: @escaping @Sendable (IPCRequestEnvelope) -> IPCResponseEnvelope) {
            self.respond = respond
        }

        func isDaemonReachable() -> Bool { true }
        func send(_ request: IPCRequestEnvelope) -> IPCResponseEnvelope {
            lock.withLock { log.append(request) }
            return respond(request)
        }
    }

    private static func fixture() throws -> Client {
        let (daemon, _, _) = try pairedIOSFixture()
        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "remote-sudo",
                                  signingIdentifier: "io.remotesudo.cli", teamIdentifier: "HY47J4787Q",
                                  cdHashHex: "cli", isHardenedRuntime: true, isAppleGenericSigned: true,
                                  isDeveloperIDApplication: true)
        return Client { request in daemon.handle(request, peer: peer) }
    }

    private func call(_ arguments: [String: Any], name: String = "request_remote_auth") -> [String: Any] {
        ["jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": ["name": name, "arguments": arguments]]
    }

    @Test func validCLIAndMCPConsumeTheExactApprovalWithoutDisclosingIt() throws {
        for cli in [true, false] {
            let client = try Self.fixture()
            let text: String
            if cli {
                let output = CapturedOutput()
                let runner = AppRunner(store: InMemorySecretStore(), output: output, daemonClient: client)
                #expect(runner.run(arguments: args + ["--challenge-sha256", digest]) == 0)
                #expect(output.stderr.isEmpty)
                text = output.stdout
            } else {
                let mcp = ZeroPlaintextMCPServer(ipcClient: client)
                let reply = try #require(mcp.handleJSONRPCObject(call(fields)))
                let result = try #require(reply["result"] as? [String: Any])
                #expect(result["isError"] as? Bool == false)
                let content = try #require(result["content"] as? [[String: Any]])
                text = try #require(content.first?["text"] as? String)
            }
            let response = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
            #expect(Set(response.keys) == ["ok", "approved", "method"])
            #expect(response["approved"] as? Bool == true && response["method"] as? String == "pair_qr")
            #expect(client.requests.map(\.method) == [.authorizeAction, .consumeAction])
            let authorization = try #require(client.requests.first?.authorizeAction)
            let consumed = try #require(client.requests.last?.consumeAction)
            #expect(authorization.parametersDigest == consumed.parametersDigest)
            #expect(authorization.requestedMaxUses == 1 && authorization.requestedTTLSeconds == 90)
            #expect(authorization.allowRemoteUnlock && authorization.preferRemoteUnlock)
            #expect(!text.contains(consumed.leaseId.uuidString) && !text.contains(digest) && !text.contains("002481"))
        }
    }

    @Test func rejectsExtraFieldsAndDoesNotReadStdinAtParseTime() throws {
        #expect(try CLIParser.parse(args + ["--qr-stdin"]) == .pairQRFromStdin(
            service: "Studio", action: "Link phone", comparisonCode: "002481", ttlSeconds: 90, jsonOutput: true))
        #expect(try CLIParser.parse(["auth", "invite", "--provider", "studio", "--json"]) ==
                .sendPairingInvite(provider: "studio", jsonOutput: true))
        for input in [args + ["--qr-stdin", "--challenge-sha256", digest], args + ["--ttl", "54"],
                      args + ["--challenge-sha256", digest, "--secret", "private"],
                      ["auth", "invite", "--provider", "../path"], ["auth", "invite", "--provider", "studio", "--route", "url"]] {
            #expect(throws: CLIParseError.self) { try CLIParser.parse(input) }
        }
        let client = try Self.fixture()
        let server = ZeroPlaintextMCPServer(ipcClient: client)
        for extra: [String: Any] in [["qr": "private"], ["ttlSeconds": true], ["ttlSeconds": 121], ["comparisonCode": ""]] {
            let input = fields.merging(extra) { _, new in new }
            let reply = try #require(server.handleJSONRPCObject(call(input)))
            #expect((reply["result"] as? [String: Any])?["isError"] as? Bool == true)
        }
        let badInvite = call(["provider": "studio", "link": "private"], name: "send_remote_pairing_invite")
        let reply = try #require(server.handleJSONRPCObject(badInvite))
        #expect((reply["result"] as? [String: Any])?["isError"] as? Bool == true)
        #expect(client.requests.isEmpty)
    }

    @Test func rejectionDoesNotEchoBrokerTextOrFallbackToLocalApproval() throws {
        let client = Client { request in
            .failure(id: request.id, exitCode: .approvalDenied, errorCode: .approvalDenied,
                     message: "private broker context", nextAction: "private hint")
        }
        let output = CapturedOutput()
        let runner = AppRunner(store: InMemorySecretStore(), output: output, daemonClient: client)
        #expect(runner.run(arguments: args + ["--challenge-sha256", digest]) == 5)
        #expect(output.stdout.contains("approval_denied") && !output.stdout.contains("private"))
        let reply = try #require(ZeroPlaintextMCPServer(ipcClient: client).handleJSONRPCObject(call(fields)))
        #expect((reply["result"] as? [String: Any])?["isError"] as? Bool == true)
        #expect(!String(describing: reply).contains("private"))
        #expect(client.requests.map(\.method) == [.authorizeAction, .authorizeAction])
    }

    private func makeProvider() throws -> URL {
        let fm = FileManager.default
        let physical = try #require(realpath(fm.temporaryDirectory.path, nil))
        defer { free(physical) }
        let root = URL(fileURLWithPath: String(cString: physical), isDirectory: true)
            .appending(path: UUID().uuidString, directoryHint: .isDirectory)
        let source = root.appending(path: "relay/invite.json")
        let config = root.appending(path: "kc-secret/PairingProviders/desk.json")
        let provider: [String: Any] = ["service": "Cydeck", "route": "design-workbench://cydeck-live",
                                       "port": 4751, "invitation": source.path]
        let offer: [String: Any] = ["host": "100.64.8.9", "port": 4751, "ticket": digest,
                                    "expiresAt": ISO8601DateFormatter().string(from: Date().addingTimeInterval(180))]
        for (url, item) in [(source, offer), (config, provider)] {
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            try JSONSerialization.data(withJSONObject: item).write(to: url)
            try #require(chmod(url.path, 0o600) == 0)
        }
        return root
    }

    @Test func invitationDeliversOnlyAndNeverReturnsTheLinkOrApproval() throws {
        let root = try makeProvider()
        defer { try? FileManager.default.removeItem(at: root) }
        let client = try Self.fixture()
        let server = ZeroPlaintextMCPServer(ipcClient: client, invitationSupport: root)
        let invite = call(["provider": "desk"], name: "send_remote_pairing_invite")
        let reply = try #require(server.handleJSONRPCObject(invite))
        let result = try #require(reply["result"] as? [String: Any])
        let content = try #require(result["content"] as? [[String: Any]])
        let text = try #require(content.first?["text"] as? String)
        let status = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Bool])
        #expect(status == ["ok": true, "delivered": true, "approved": false])
        #expect(client.requests.map(\.method) == [.authorizeAction, .consumeAction])
        let authorization = try #require(client.requests.first?.authorizeAction)
        let consumed = try #require(client.requests.last?.consumeAction)
        #expect(authorization.subject == RemoteInvitation.subject && authorization.operation == "deliver")
        #expect(consumed.parametersDigest == authorization.parametersDigest)
        #expect(!String(describing: reply).contains(digest))
    }

    @Test func expiredInvitationAndMissingDaemonFailClosed() throws {
        let past = Date().addingTimeInterval(-60)
        let offer = try #require(RemoteInvitation(service: "Cydeck",
            link: "design-workbench://cydeck-live/100.64.8.9/" + digest,
            expiresAt: past.addingTimeInterval(10), now: past))
        let client = try Self.fixture()
        #expect(throws: RemoteAuthBroker.Failure.timeout) {
            _ = try RemoteAuthBroker.sendInvitation(offer, client: client)
        }
        #expect(client.requests.isEmpty)
        let output = CapturedOutput()
        let cli = AppRunner(store: InMemorySecretStore(), output: output)
        #expect(cli.run(arguments: ["auth", "invite", "--provider", "desk", "--json"]) != 0)
        #expect(output.stdout.contains("delivery_failed") && !output.stdout.contains("desk"))
    }

    @Test(arguments: [false, true])
    func cancellationOfBlockedStdioCallPreventsConsumptionAndStillAnswersPing(_ invite: Bool) throws {
        let source = try Self.fixture()
        let entered = DispatchSemaphore(value: 0), resume = DispatchSemaphore(value: 0)
        let client = Client { request in
            entered.signal()
            _ = resume.wait(timeout: .now() + 5)
            return source.send(request)
        }
        let root = try makeProvider()
        defer { try? FileManager.default.removeItem(at: root) }
        let server = ZeroPlaintextMCPServer(ipcClient: client, invitationSupport: root)
        let sendInvite = call(["provider": "desk"], name: "send_remote_pairing_invite")
        let request = invite ? sendInvite : call(fields)
        let input = Pipe(), output = Pipe()
        let stopped = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            server.runStdioLoop(input: input.fileHandleForReading, output: output.fileHandleForWriting)
            stopped.signal()
        }
        defer { resume.signal(); try? input.fileHandleForWriting.close() }
        let writer = input.fileHandleForWriting
        try writer.write(contentsOf: JSONSerialization.data(withJSONObject: request) + Data([10]))
        let started = entered.wait(timeout: .now() + 3)
        try #require(started == .success)
        let busy = server.handleJSONRPCObject(call(fields))
        #expect(busy?["error"] != nil)
        #expect(server.handleJSONRPCObject(sendInvite)?["error"] != nil)
        let reader = output.fileHandleForReading
        try writer.write(contentsOf: Data("""
        {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":42}}
        {"jsonrpc":"2.0","id":43,"method":"ping"}

        """.utf8))
        var watched = pollfd(fd: reader.fileDescriptor, events: Int16(POLLIN), revents: 0)
        let ready = poll(&watched, 1, 3000)
        try #require(ready == 1)
        let reply = try #require(try JSONSerialization.jsonObject(with: reader.availableData) as? [String: Any])
        try #require(reply["id"] as? Int == 43)
        resume.signal()
        try writer.close()
        let ended = stopped.wait(timeout: .now() + 3)
        #expect(ended == .success)
        #expect(client.requests.map(\.method) == [.authorizeAction])
    }

    @Test func socketShutdownAndDaemonIdentityAreBoundToTheRequest() throws {
        let token = RemoteAuthCancellation()
        var sockets: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
        defer { sockets.forEach { _ = close($0) } }
        try token.attach(sockets[0])
        token.cancel()
        token.detach()
        var byte: UInt8 = 0
        #expect(recv(sockets[1], &byte, 1, MSG_DONTWAIT) == 0)
        #expect(throws: RemoteAuthBroker.Failure.cancelled) { try token.attach(sockets[1]) }
        func peer(_ id: String, signed: Bool = true) -> IPCPeerContext {
            IPCPeerContext(uid: geteuid(), pid: getpid(), processName: "Broker", signingIdentifier: id,
                           teamIdentifier: "HY47J4787Q", isAppleGenericSigned: signed)
        }
        #expect(RemoteAuthBroker.trustsServer(peer("dev.oozoofrog.RemoteSudoMac")))
        #expect(!RemoteAuthBroker.trustsServer(peer("dev.oozoofrog.RemoteSudoMac", signed: false)))
        #expect(!RemoteAuthBroker.trustsServer(peer("io.remotesudo.cli")))
    }
}

import Darwin
import Foundation
import KcSecretCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import SwiftailPairing
import Synchronization
import Testing

private final class StubLocalAuth: LocalAuthenticator, @unchecked Sendable {
    var available: Bool = true
    var callCount: Int = 0
    var errorToThrow: Error?

    func availability() -> LocalAuthAvailability {
        LocalAuthAvailability(
            canAuthenticate: available,
            biometryKind: "touch_id",
            passcodeFallbackAvailable: available
        )
    }

    func authenticate(reason: String) throws -> ApprovalAuthMethod {
        callCount += 1
        if let errorToThrow { throw errorToThrow }
        return .localBiometrics
    }
}

private struct StubScreenLock: ScreenLockDetector {
    let locked: Bool
    func isScreenLocked() -> Bool { locked }
}

private final class StubRemoteChannel: RemoteApprovalChannel, @unchecked Sendable {
    let channelName = "iPhone Face ID (Swiftail)"
    let isAvailable: Bool
    let decision: ApprovalDecision

    init(isAvailable: Bool, decision: ApprovalDecision) {
        self.isAvailable = isAvailable
        self.decision = decision
    }

    func requestApproval(_ request: ApprovalRequest) throws -> ApprovalDecision {
        decision
    }
}

@Suite("Phase 2: Unix Socket IPC, DaemonService, ApprovalQueue & Swiftail")
struct Phase2DaemonIPCTests {
    private func makeTempDir() -> URL {
        // Keep socket path short (< 104 bytes sun_path limit on macOS)
        URL(fileURLWithPath: "/tmp/kcsec-\(UUID().uuidString.prefix(8))", isDirectory: true)
    }

    private func waitForSignal(_ semaphore: DispatchSemaphore) async -> Bool {
        await withCheckedContinuation { continuation in
            DispatchQueue.global().async {
                continuation.resume(returning: semaphore.wait(timeout: .now() + 5) == .success)
            }
        }
    }

    private func handleInBackground(
        _ daemon: DaemonService,
        request: IPCRequestEnvelope,
        peer: IPCPeerContext,
        finished: DispatchSemaphore? = nil
    ) -> Task<IPCResponseEnvelope, Never> {
        Task {
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let response = daemon.handle(request, peer: peer)
                    finished?.signal()
                    continuation.resume(returning: response)
                }
            }
        }
    }

    @Test("Broker execution gets its own IPC receive timeout")
    func brokerReceiveTimeout() {
        let client = UnixSocketIPCClient()
        let configured = ProcessInfo.processInfo.environment["KC_SECRET_RUN_TIMEOUT_SECONDS"].flatMap(Int.init)
        let brokerTimeout = min(max(configured ?? 1800, 60), 7200)
        let expected = max(150, brokerTimeout)
        #expect(client.effectiveReceiveTimeoutSeconds(for: .runWithBroker) == expected)
        #expect(client.effectiveReceiveTimeoutSeconds(for: .execWithLease) == expected)
        #expect(client.effectiveReceiveTimeoutSeconds(for: .ping) == 150)
        #expect(client.effectiveReceiveTimeoutSeconds(for: .status) == 150)
        let shortClient = UnixSocketIPCClient(timeoutSeconds: 5)
        #expect(shortClient.effectiveReceiveTimeoutSeconds(for: .runWithBroker) == brokerTimeout)
        #expect(shortClient.effectiveReceiveTimeoutSeconds(for: .ping) == 5)
        let patientClient = UnixSocketIPCClient(timeoutSeconds: 8000)
        #expect(patientClient.effectiveReceiveTimeoutSeconds(for: .execWithLease) == 8000)
    }

    @Test("RedactingProcessExecutor starts the child in the requested working directory")
    func executorWorkingDirectory() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }

        let stdout = Mutex(Data())
        let executor = RedactingProcessExecutor(writeStdoutData: { chunk in stdout.withLock { $0.append(chunk) } })
        let exitCode = try executor.execute(command: "/bin/pwd", arguments: [], delivery: SecretDelivery(), workingDirectory: dir.path)
        let output = stdout.withLock { String(decoding: $0, as: UTF8.self) }
        let resolvedPath = Darwin.realpath(dir.path, nil)
        let physicalPath = try #require(resolvedPath)
        defer { free(physicalPath) }
        #expect(exitCode == 0)
        #expect(output == "\(String(cString: physicalPath))\n")
    }

    @Test("Broker disconnect cancels the pending Mac approval before spawning")
    func disconnectCancelsBrokerApproval() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.json"), masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(title: "Broker", envKey: "BROKER_TEST_KEY", secret: "broker-test-secret")
        let pending = DispatchSemaphore(value: 0)
        let queue = ApprovalQueueController(localAuthenticator: StubLocalAuth(), timeoutSeconds: 10)
        queue.setQueueObserver { items in
            if !items.isEmpty { pending.signal() }
        }
        let executor = MockProcessExecutor()
        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: queue,
            processExecutor: executor,
            initiallyUnlocked: true
        )
        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "broker-test")
        let request = IPCRequestEnvelope(method: .runWithBroker, brokerRun: IPCBrokerRunRequest(
            envBindings: [IPCEnvBinding(envVar: "BROKER_TEST_KEY", keyName: "BROKER_TEST_KEY")], command: "/usr/bin/true"
        ))
        let task = handleInBackground(daemon, request: request, peer: peer)
        try #require(await waitForSignal(pending))

        daemon.handleClientDisconnect(request)

        let response = await task.value
        #expect(response.exitCode == .approvalDenied)
        #expect(queue.pendingItems().isEmpty)
        #expect(executor.invocations.isEmpty)
        #expect(vault.decryptionCount == 0)
    }

    @Test("Broker disconnect terminates and reaps a running child", arguments: [IPCMethod.runWithBroker, .execWithLease], [false, true])
    func disconnectTerminatesBrokerChild(method: IPCMethod, ignoresSIGTERM: Bool) async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.json"), masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(title: "Broker", envKey: "BROKER_TEST_KEY", secret: "broker-test-secret")
        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            localAuthenticator: StubLocalAuth(),
            screenLockDetector: StubScreenLock(locked: false),
            initiallyUnlocked: true
        )
        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "broker-test")
        let bindings = [IPCEnvBinding(envVar: "BROKER_TEST_KEY", keyName: "BROKER_TEST_KEY")]
        let command = "/bin/sh"
        let trap = ignoresSIGTERM ? "trap '' TERM; " : ""
        let script = "[ . -ef \"$1\" ] || exit 99; \(trap)printf '%s\\n' \"$$\" > ready.pid; exec /bin/sleep 30"
        let arguments = ["-c", script, "broker-test", dir.path]
        let request: IPCRequestEnvelope
        if method == .runWithBroker {
            request = IPCRequestEnvelope(method: method, brokerRun: IPCBrokerRunRequest(
                envBindings: bindings, command: command, arguments: arguments, workingDirectory: dir.path
            ))
        } else {
            let lease = try daemon.leaseRegistry.issueLease(
                keys: ["BROKER_TEST_KEY"], allowedActions: [.exec(binaryPaths: [command], allowShell: true)],
                holderDigest: peer.identityDigest, maxUses: 1, ttlSeconds: 60, maxDepth: 0
            )
            request = IPCRequestEnvelope(method: method, execWithLease: IPCExecWithLeaseRequest(
                leaseID: lease.id, envBindings: bindings, command: command, arguments: arguments, workingDirectory: dir.path
            ))
        }

        let finished = DispatchSemaphore(value: 0)
        let task = handleInBackground(daemon, request: request, peer: peer, finished: finished)
        let marker = dir.appendingPathComponent("ready.pid")
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(5)
        var childPID: pid_t?
        while childPID == nil, clock.now < deadline {
            if let text = try? String(contentsOf: marker, encoding: .utf8), text.hasSuffix("\n") {
                childPID = pid_t(text.trimmingCharacters(in: .newlines))
            } else {
                try await Task.sleep(for: .milliseconds(20))
            }
        }

        daemon.handleClientDisconnect(request)

        let pid = try #require(childPID)
        try #require(pid > 0)
        try #require(await waitForSignal(finished))
        let response = await task.value
        let expectedSignal = ignoresSIGTERM ? SIGKILL : SIGTERM
        #expect(response.execResult?.childExitCode == 128 + expectedSignal)
        let pidStatus = Darwin.kill(pid, 0)
        let pidError = errno
        #expect(pidStatus == -1 && pidError == ESRCH)
    }

    @Test("Broker disconnect dismisses the locked-Mac HPKE approval")
    func disconnectDismissesLockedBrokerApproval() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.json"), keyringStore: InMemoryMasterKeyringStore()
        )
        _ = try vault.putRecord(title: "Broker", envKey: "BROKER_TEST_KEY", secret: "broker-test-secret")
        let iphone = DeviceKeyDescriptor(
            deviceID: UUID(), deviceName: "Test iPhone", publicKeyX963: try SoftwareDeviceKeyProvider().publicKeyX963()
        )
        let relay = InMemoryCloudKitTransport()
        let dispatched = DispatchSemaphore(value: 0)
        let orchestrator = HybridApprovalOrchestrator(
            pairedDevices: { [iphone] }, cloudKitRelay: relay,
            swiftailDispatcher: { _ in dispatched.signal() }, defaultTimeoutSeconds: 10
        )
        let executor = MockProcessExecutor()
        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            remoteChannel: orchestrator,
            screenLockDetector: StubScreenLock(locked: true),
            processExecutor: executor
        )
        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "broker-test")
        let request = IPCRequestEnvelope(method: .runWithBroker, brokerRun: IPCBrokerRunRequest(
            envBindings: [IPCEnvBinding(envVar: "BROKER_TEST_KEY", keyName: "BROKER_TEST_KEY")], command: "/usr/bin/true"
        ))
        let finished = DispatchSemaphore(value: 0)
        let task = handleInBackground(daemon, request: request, peer: peer, finished: finished)
        try #require(await waitForSignal(dispatched))
        #expect(try relay.fetchPendingApprovalRequests(since: nil).count == 1)

        daemon.handleClientDisconnect(request)

        try #require(await waitForSignal(finished))
        let response = await task.value
        #expect(response.exitCode == .approvalDenied)
        #expect(try relay.fetchPendingApprovalRequests(since: nil).isEmpty)
        #expect(executor.invocations.isEmpty)
        #expect(vault.decryptionCount == 0)
    }

    @Test("Unix Domain Socket IPC round-trip enforces 0600 permissions, batch approval, 5m cache, audit log, and zero-secret events")
    func unixSocketIPCRoundTripApprovalAndCache() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let socketURL = dir.appendingPathComponent("ipc.sock")
        let vaultURL = dir.appendingPathComponent("vault.v2.json")
        let auditURL = dir.appendingPathComponent("audit.v2.json")

        let vault = EncryptedVaultStore(vaultURL: vaultURL, masterKeyStore: InMemoryMasterKeyStore())
        let secret = "sk-phase2-ipc-secret-token-987654321"
        _ = try vault.putRecord(title: "OpenAI", envKey: "OPENAI_API_KEY", secret: secret)
        _ = try vault.putRecord(
            title: "OneShot",
            envKey: "ONE_SHOT_KEY",
            secret: "one-shot-secret-12345",
            policy: SecretPolicy(oneTime: true)
        )

        let auditLog = AuditLogStore(fileURL: auditURL)
        let localAuth = StubLocalAuth()
        let swiftail = SwiftailTransportProvider(
            stateDirectory: dir.appendingPathComponent("swiftail-state"),
            pairingDirectory: dir.appendingPathComponent("swiftail-pairing")
        )

        let queue = ApprovalQueueController(
            localAuthenticator: localAuth,
            timeoutSeconds: 5
        )
        queue.setQueueObserver { items in
            // Simulate owner tapping [5분간 허용] on the KCSecretMac menu bar card
            if let first = items.first {
                DispatchQueue.global().async {
                    _ = queue.resolve(requestID: first.id, action: .approveWithSessionCache)
                }
            }
        }

        let exec = MockProcessExecutor()
        let daemon = DaemonService(
            store: vault,
            auditLog: auditLog,
            localAuthenticator: localAuth,
            screenLockDetector: StubScreenLock(locked: false),
            swiftailProvider: swiftail,
            interactiveApproval: queue,
            processExecutor: exec,
            initiallyUnlocked: true
        )

        let server = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            daemon.handle(req, peer: peer)
        }
        try server.start()
        defer { server.stop() }

        // Verify 0600 socket permissions
        let attrs = try FileManager.default.attributesOfItem(atPath: socketURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        let client = UnixSocketIPCClient(socketURL: socketURL, timeoutSeconds: 5)
        #expect(client.isDaemonReachable())

        // 1. doctor --json sees daemon_running == true and swiftail_state == "stopped"
        let docOut = CapturedOutput()
        let docRunner = AppRunner(store: vault, output: docOut, daemonClient: client)
        #expect(docRunner.run(arguments: ["doctor", "--json"]) == 0)
        #expect(docOut.stdout.contains("\"daemon_running\":true"))
        #expect(docOut.stdout.contains("\"swiftail_state\":\"stopped\""))
        #expect(!docOut.stdout.contains(secret))

        // 2. list --json and status --json over IPC perform ZERO vault decryptions
        let listOut = CapturedOutput()
        let listRunner = AppRunner(store: vault, output: listOut, daemonClient: client)
        #expect(listRunner.run(arguments: ["list", "--json"]) == 0)
        #expect(listOut.stdout.contains("OPENAI_API_KEY"))
        #expect(!listOut.stdout.contains(secret))

        let statusOut = CapturedOutput()
        let statusRunner = AppRunner(store: vault, output: statusOut, daemonClient: client)
        #expect(statusRunner.run(arguments: ["status", "OPENAI_API_KEY", "--json"]) == 0)
        #expect(statusOut.stdout.contains("\"masked\":\"sk-p...4321\""))
        #expect(!statusOut.stdout.contains(secret))
        #expect(vault.decryptionCount == 0)

        // 3. First `run` over IPC -> approves via menu bar card + Touch ID + executes inside broker (zero plaintext over IPC)
        let runOut = CapturedOutput()
        var events: [ApprovalEventPayload] = []
        let runRunner = AppRunner(
            store: vault,
            executor: MockProcessExecutor(),
            output: runOut,
            daemonClient: client,
            approvalEventObserver: { events.append($0) }
        )
        #expect(runRunner.run(arguments: ["run", "-k", "OPENAI_API_KEY", "--", "curl", "https://api.example.com"]) == 0)
        #expect(exec.invocations.count == 1)
        #expect(exec.invocations[0].delivery.environment["OPENAI_API_KEY"] == secret)
        #expect(localAuth.callCount == 1)
        #expect(events.map(\.event) == [.pending, .granted])
        #expect(auditLog.recentEntries().first?.outcome == .approved)

        // 4. Second `run` within 5 minutes -> served from scoped session cache (0 new Touch ID prompts)
        #expect(runRunner.run(arguments: ["run", "-k", "OPENAI_API_KEY", "--", "curl", "https://api.example.com"]) == 0)
        #expect(exec.invocations.count == 2)
        #expect(localAuth.callCount == 1)
    }

    @Test("Unix Socket IPC handles denial, timeout, and screen-locked remote iPhone unlock deterministically")
    func unixSocketIPCDenialTimeoutAndScreenLock() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let socketURL = dir.appendingPathComponent("ipc.sock")
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(
            title: "Deploy",
            envKey: "DEPLOY_TOKEN",
            secret: "deploy-secret-value-12345",
            policy: SecretPolicy(oneTime: true)
        )

        // Case A: Explicit denial via ApprovalQueueController -> exit code 5, one-time key preserved
        let denyQueue = ApprovalQueueController(
            localAuthenticator: StubLocalAuth(),
            timeoutSeconds: 2
        )
        denyQueue.setQueueObserver { items in
            if let first = items.first {
                DispatchQueue.global().async {
                    _ = denyQueue.resolve(requestID: first.id, action: .deny)
                }
            }
        }
        let denyDaemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit-deny.json")),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: denyQueue
        )
        let denyServer = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            denyDaemon.handle(req, peer: peer)
        }
        try denyServer.start()
        let client = UnixSocketIPCClient(socketURL: socketURL, timeoutSeconds: 5)
        let runner = AppRunner(store: vault, executor: MockProcessExecutor(), output: CapturedOutput(), daemonClient: client)
        #expect(runner.run(arguments: ["run", "-k", "DEPLOY_TOKEN", "--", "true"]) == AgentExitCode.approvalDenied.rawValue)
        #expect(try vault.metadata(name: "DEPLOY_TOKEN") != nil)
        #expect(vault.decryptionCount == 0)
        denyServer.stop()

        // Case B: Timeout -> exit code 6
        let timeoutQueue = ApprovalQueueController(localAuthenticator: StubLocalAuth(), timeoutSeconds: 0.15)
        let timeoutDaemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit-timeout.json")),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: timeoutQueue
        )
        let timeoutServer = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            timeoutDaemon.handle(req, peer: peer)
        }
        try timeoutServer.start()
        #expect(runner.run(arguments: ["run", "-k", "DEPLOY_TOKEN", "--", "true"]) == AgentExitCode.approvalTimeout.rawValue)
        timeoutServer.stop()

        // Case C: Screen locked + paired iPhone remote channel -> approved via remoteIOSDeviceKey
        let remoteChannel = StubRemoteChannel(
            isAvailable: true,
            decision: .approved(
                method: .remoteIOSDeviceKey,
                cacheEligible: false,
                grantedAt: Date(),
                deviceName: "Owner iPhone"
            )
        )
        let exec = MockProcessExecutor()
        let lockedDaemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit-locked.json")),
            remoteChannel: remoteChannel,
            screenLockDetector: StubScreenLock(locked: true),
            processExecutor: exec
        )
        let lockedServer = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            lockedDaemon.handle(req, peer: peer)
        }
        try lockedServer.start()
        defer { lockedServer.stop() }
        let lockedRunner = AppRunner(store: vault, executor: MockProcessExecutor(), output: CapturedOutput(), daemonClient: client)
        #expect(lockedRunner.run(arguments: ["run", "-k", "DEPLOY_TOKEN", "--", "true"]) == 0)
        #expect(exec.invocations.count == 1)
        // One-time key was consumed after remote iPhone approval
        #expect(try vault.metadata(name: "DEPLOY_TOKEN") == nil)
    }

    @Test("AutoClearingClipboardManager writes secret and clears automatically after delay")
    func clipboardAutoClear() async {
        final class Box: @unchecked Sendable {
            private let lock = NSLock()
            private var value: String?
            func set(_ next: String?) {
                lock.lock()
                value = next
                lock.unlock()
            }
            func get() -> String? {
                lock.lock()
                defer { lock.unlock() }
                return value
            }
        }
        let box = Box()
        let cleared = DispatchSemaphore(value: 0)
        let manager = AutoClearingClipboardManager(
            autoClearDelaySeconds: 0.1,
            writeAction: { box.set($0) },
            clearAction: {
                box.set(nil)
                cleared.signal()
            }
        )
        defer { withExtendedLifetime(manager) {} }
        manager.copySecret("temporary-clipboard-secret")
        #expect(box.get() == "temporary-clipboard-secret")

        #expect(await waitForSignal(cleared))
        #expect(box.get() == nil)
    }

    @Test("SwiftailTransportProvider reports stopped state cleanly and renders PairingOffer QR codes")
    func swiftailTransportDefaultsAndPairingQR() async throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let provider = SwiftailTransportProvider(
            stateDirectory: dir.appendingPathComponent("state"),
            pairingDirectory: dir.appendingPathComponent("pairing")
        )
        #expect(provider.kind == .swiftailInProcess)
        #expect(!provider.isConfigured)
        #expect(provider.currentSnapshot().state == .stopped)

        #expect(throws: SwiftailTransportError.nodeNotRunning) {
            _ = try provider.resolveEndpoint()
        }

        // Verify SwiftailPairing offer QR generation works offline without starting a live tailnet
        let secret32 = try TOTPAuth.randomURLSafeToken(byteCount: 32)
        let offer = try PairingOffer(
            link: "kc-secret://pair#v=1&h=kc-secret-mac.tail0001.ts.net&p=4747&s=\(secret32)&e=1900000000"
        )
        let qr = SwiftailTransportProvider.renderPairingQRCode(offer: offer)
        #expect(qr != nil)
        #expect((qr?.width ?? 0) > 20)
    }
}

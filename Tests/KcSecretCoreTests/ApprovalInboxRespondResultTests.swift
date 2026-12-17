import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import Synchronization
import Testing

@Suite("ApprovalInbox respond commit result")
struct ApprovalInboxRespondResultTests {
    private static let fixedNow = Date(timeIntervalSince1970: 1_765_000_000)

    // MARK: - Test Doubles

    private struct VaultHarness {
        let dir: URL
        let vault: EncryptedVaultStore

        init() throws {
            dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("approval-inbox-respond-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            vault = EncryptedVaultStore(
                vaultURL: dir.appendingPathComponent("vault.v2.json"),
                keyringStore: InMemoryMasterKeyringStore(),
                now: { ApprovalInboxRespondResultTests.fixedNow }
            )
        }

        func clean() {
            try? FileManager.default.removeItem(at: dir)
        }
    }

    private enum StubAuthBehavior: Sendable {
        case succeed
        case cancel
        case fail(String)
        case suspend(onEntered: @Sendable () -> Void, gate: AsyncGate)
    }

    private final class AsyncGate: Sendable {
        private let state = Mutex<(opened: Bool, waiters: [CheckedContinuation<Void, Never>])>((false, []))

        func wait() async {
            await withCheckedContinuation { continuation in
                let resumeNow = state.withLock { s -> Bool in
                    if s.opened { return true }
                    s.waiters.append(continuation)
                    return false
                }
                if resumeNow {
                    continuation.resume()
                }
            }
        }

        func open() {
            let waiters = state.withLock { s -> [CheckedContinuation<Void, Never>] in
                s.opened = true
                let list = s.waiters
                s.waiters.removeAll()
                return list
            }
            for waiter in waiters {
                waiter.resume()
            }
        }
    }

    private actor StubAuthenticator: UserPresenceAuthenticator {
        let behavior: StubAuthBehavior
        private(set) var calls = 0

        init(_ behavior: StubAuthBehavior = .succeed) {
            self.behavior = behavior
        }

        func authenticate(reason: String) async throws -> ApprovalAuthMethod {
            calls += 1
            switch behavior {
            case .succeed:
                return .localBiometrics
            case .cancel:
                throw CancellationError()
            case .fail(let message):
                throw StubError(message)
            case let .suspend(onEntered, gate):
                onEntered()
                await gate.wait()
                try Task.checkCancellation()
                return .localBiometrics
            }
        }
    }

    private struct StubError: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }

    private final class FailingCommitTransport: CloudKitApprovalRelayTransport, @unchecked Sendable {
        private let relay = InMemoryCloudKitTransport()
        let error: any Error

        init(error: any Error = StubError("Simulated relay write failure")) {
            self.error = error
        }

        func uploadEncryptedBlobs(_ blobs: [UUID: Data]) throws { try relay.uploadEncryptedBlobs(blobs) }
        func fetchEncryptedBlobs(since: Date?) throws -> [Data] { try relay.fetchEncryptedBlobs(since: since) }
        func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws { try relay.publishTrustedDevice(descriptor) }
        func fetchTrustedDevices() throws -> [DeviceKeyDescriptor] { try relay.fetchTrustedDevices() }
        func deleteTrustedDevice(deviceID: UUID) throws { try relay.deleteTrustedDevice(deviceID: deviceID) }
        func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws {
            try relay.publishApprovalRequest(payloadData, requestID: requestID)
        }
        func fetchPendingApprovalRequests(since: Date?) throws -> [Data] {
            try relay.fetchPendingApprovalRequests(since: since)
        }
        func commitApprovalResponseCAS(requestID: UUID, responseData: Data, expectedChangeTag: String?) throws -> String {
            throw error
        }
        func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)? {
            try relay.fetchApprovalResponse(requestID: requestID)
        }
        func dismissApprovalRequest(requestID: UUID) throws { try relay.dismissApprovalRequest(requestID: requestID) }
        func registerSilentSubscriptions() throws { try relay.registerSilentSubscriptions() }
    }

    private final class StubCompanionLink: CompanionLink, @unchecked Sendable {
        let accepted: Bool
        let incoming: AsyncStream<CompanionMessage>
        private let sentStorage = Mutex<[CompanionMessage]>([])

        init(accepted: Bool) {
            self.accepted = accepted
            let (stream, continuation) = AsyncStream<CompanionMessage>.makeStream()
            self.incoming = stream
            continuation.finish()
        }

        var sent: [CompanionMessage] {
            sentStorage.withLock { $0 }
        }

        @discardableResult
        func send(_ message: CompanionMessage) -> Bool {
            sentStorage.withLock { $0.append(message) }
            return accepted
        }
    }

    // MARK: - Helpers

    private static func makeIdentity(_ deviceClass: AppleDeviceClass) -> DeviceIdentity {
        DeviceIdentity(
            id: UUID(),
            name: "Test \(deviceClass.rawValue)",
            deviceClass: deviceClass,
            signer: SoftwareDeviceKeyProvider()
        )
    }

    private static func makeEnvelope(
        createdAt: Date = fixedNow
    ) -> ApprovalRelayEnvelope {
        let request = ApprovalRequest(
            keys: ["API_KEY"],
            action: "run",
            requesterDeviceID: UUID(),
            createdAt: createdAt
        )
        return ApprovalRelayEnvelope(request: request, challengeNonce: Data(repeating: 0x2A, count: 32))
    }

    @MainActor
    private static func makeInbox(
        vault: EncryptedVaultStore,
        deviceClass: AppleDeviceClass = .iPhone,
        authenticator: StubAuthenticator = StubAuthenticator(.succeed),
        transport: (any CloudKitApprovalRelayTransport)?,
        companion: (any CompanionLink)? = nil,
        status: StatusFeed = StatusFeed(),
        now: @escaping @Sendable () -> Date = { fixedNow }
    ) -> ApprovalInbox {
        let selector = if let transport {
            RelayTransportSelector(isCloudKitEnabled: true, testingTransport: transport)
        } else {
            RelayTransportSelector(isCloudKitEnabled: false)
        }
        return ApprovalInbox(
            vault: vault,
            identity: makeIdentity(deviceClass),
            authenticator: authenticator,
            trustedDirectory: TrustedDeviceDirectory(),
            transportSelector: selector,
            settings: { .init() },
            companion: companion,
            status: status,
            now: now
        )
    }

    // MARK: - Tests

    @MainActor
    @Test("returns true only when this device commits (.committed)")
    func returnsTrueOnLocalCommit() async throws {
        let harness = try VaultHarness()
        defer { harness.clean() }
        let cloud = InMemoryCloudKitTransport()
        let status = StatusFeed()
        let inbox = Self.makeInbox(vault: harness.vault, transport: cloud, status: status)

        let envelope = Self.makeEnvelope()
        let raw = try ApprovalRelayCodec.encode(envelope)
        try cloud.publishApprovalRequest(raw, requestID: envelope.request.id)
        inbox.receive([raw])

        let committed = await inbox.respond(id: envelope.request.id, action: .approve)
        #expect(committed == true)
        #expect(inbox.items.isEmpty)
        #expect(status.current?.kind == .success)
        #expect(try cloud.fetchApprovalResponse(requestID: envelope.request.id) != nil)
    }

    @MainActor
    @Test("returns false when another device already committed (.alreadyAnswered)")
    func returnsFalseOnAlreadyAnswered() async throws {
        let harness = try VaultHarness()
        defer { harness.clean() }
        let cloud = InMemoryCloudKitTransport()
        let status = StatusFeed()
        let inbox = Self.makeInbox(vault: harness.vault, transport: cloud, status: status)

        let envelope = Self.makeEnvelope()
        let raw = try ApprovalRelayCodec.encode(envelope)
        try cloud.publishApprovalRequest(raw, requestID: envelope.request.id)
        // Another device wins CAS before this device commits.
        _ = try cloud.commitApprovalResponseCAS(
            requestID: envelope.request.id,
            responseData: Data("other-device-response".utf8),
            expectedChangeTag: nil
        )
        inbox.receive([raw])

        let committed = await inbox.respond(id: envelope.request.id, action: .approve)
        #expect(committed == false)
        #expect(inbox.items.isEmpty)
        #expect(status.current?.kind == .info)
    }

    @MainActor
    @Test("returns false on transport failure, missing transport, auth failure, and missing request")
    func returnsFalseOnFailuresAndMissingRequest() async throws {
        let harness = try VaultHarness()
        defer { harness.clean() }

        // 1. Unknown request ID
        let emptyInbox = Self.makeInbox(vault: harness.vault, transport: InMemoryCloudKitTransport())
        #expect(await emptyInbox.respond(id: UUID(), action: .approve) == false)

        // 2. CloudKit commit error
        let failingTransport = FailingCommitTransport()
        let failingInbox = Self.makeInbox(vault: harness.vault, transport: failingTransport)
        let envelope1 = Self.makeEnvelope()
        failingInbox.receive([try ApprovalRelayCodec.encode(envelope1)])
        #expect(await failingInbox.respond(id: envelope1.request.id, action: .approve) == false)
        if case .failed = failingInbox.items.first?.submissionState {
            // expected
        } else {
            Issue.record("Expected failed state after transport error")
        }

        // 3. CloudKit disabled / unavailable transport
        let disabledInbox = Self.makeInbox(vault: harness.vault, transport: nil)
        let envelope2 = Self.makeEnvelope()
        disabledInbox.receive([try ApprovalRelayCodec.encode(envelope2)])
        #expect(await disabledInbox.respond(id: envelope2.request.id, action: .approve) == false)

        // 4. Biometric authentication failure
        let authFailInbox = Self.makeInbox(
            vault: harness.vault,
            authenticator: StubAuthenticator(.fail("Touch ID failed")),
            transport: InMemoryCloudKitTransport()
        )
        let envelope3 = Self.makeEnvelope()
        authFailInbox.receive([try ApprovalRelayCodec.encode(envelope3)])
        #expect(await authFailInbox.respond(id: envelope3.request.id, action: .approve) == false)
    }

    @MainActor
    @Test("returns false when cancelled during authentication and resets item to idle")
    func returnsFalseOnCancellation() async throws {
        let harness = try VaultHarness()
        defer { harness.clean() }
        let cloud = InMemoryCloudKitTransport()
        let inbox = Self.makeInbox(
            vault: harness.vault,
            authenticator: StubAuthenticator(.cancel),
            transport: cloud
        )

        let envelope = Self.makeEnvelope()
        inbox.receive([try ApprovalRelayCodec.encode(envelope)])

        let committed = await inbox.respond(id: envelope.request.id, action: .approve)
        #expect(committed == false)
        #expect(inbox.items.first?.submissionState == .idle)
        #expect(try cloud.fetchApprovalResponse(requestID: envelope.request.id) == nil)
    }

    @MainActor
    @Test("returns false for concurrent duplicate respond and when another device settles via refresh mid-flight")
    func returnsFalseForConcurrentCallAndMidFlightPreApproval() async throws {
        let harness = try VaultHarness()
        defer { harness.clean() }
        let cloud = InMemoryCloudKitTransport()
        let enteredAuth = AsyncGate()
        let releaseAuth = AsyncGate()
        let auth = StubAuthenticator(.suspend(onEntered: { enteredAuth.open() }, gate: releaseAuth))
        let inbox = Self.makeInbox(vault: harness.vault, authenticator: auth, transport: cloud)

        let envelope = Self.makeEnvelope()
        let raw = try ApprovalRelayCodec.encode(envelope)
        try cloud.publishApprovalRequest(raw, requestID: envelope.request.id)
        inbox.receive([raw])

        let firstTask = Task { @MainActor in
            await inbox.respond(id: envelope.request.id, action: .approve)
        }
        await enteredAuth.wait()
        #expect(inbox.items.first?.submissionState == .submitting)

        // Duplicate call while already submitting must immediately return false.
        let duplicateResult = await inbox.respond(id: envelope.request.id, action: .approve)
        #expect(duplicateResult == false)

        // Another device commits while this device is still in authentication, and refresh settles the card.
        _ = try cloud.commitApprovalResponseCAS(
            requestID: envelope.request.id,
            responseData: Data("peer-committed".utf8),
            expectedChangeTag: nil
        )
        try await inbox.refresh()
        #expect(inbox.items.isEmpty)

        releaseAuth.open()
        let firstResult = await firstTask.value
        #expect(firstResult == false)
    }

    @MainActor
    @Test("returns false when Watch queues response for iPhone companion relay (.waitingRelay)")
    func returnsFalseWhenWatchQueuesWaitingRelay() async throws {
        let harness = try VaultHarness()
        defer { harness.clean() }
        let failingTransport = FailingCommitTransport()
        let companion = StubCompanionLink(accepted: true)
        let inbox = Self.makeInbox(
            vault: harness.vault,
            deviceClass: .watch,
            transport: failingTransport,
            companion: companion
        )

        let envelope = Self.makeEnvelope()
        inbox.receive([try ApprovalRelayCodec.encode(envelope)])

        let queuedResult = await inbox.respond(id: envelope.request.id, action: .approve)
        #expect(queuedResult == false)
        #expect(inbox.items.first?.submissionState == .waitingRelay)
        #expect(companion.sent.count == 1)

        // Repeated call while waitingRelay must also return false.
        let secondResult = await inbox.respond(id: envelope.request.id, action: .approve)
        #expect(secondResult == false)
    }
}

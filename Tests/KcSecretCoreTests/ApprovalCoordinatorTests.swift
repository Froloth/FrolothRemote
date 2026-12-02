import Foundation
import KcSecretCore
import KcSecretDomain
import KcSecretProtocol
import Testing

private final class MockLocalAuthenticator: LocalAuthenticator, @unchecked Sendable {
    var avail: LocalAuthAvailability
    var resultMethod: ApprovalAuthMethod
    var errorToThrow: Error?
    var callCount = 0
    var lastReason: String?

    init(
        available: Bool = true,
        biometryKind: String = "touch_id",
        resultMethod: ApprovalAuthMethod = .localBiometrics,
        errorToThrow: Error? = nil
    ) {
        self.avail = LocalAuthAvailability(
            canAuthenticate: available,
            biometryKind: biometryKind,
            passcodeFallbackAvailable: available,
            unavailableReason: available ? nil : "Screen is locked"
        )
        self.resultMethod = resultMethod
        self.errorToThrow = errorToThrow
    }

    func availability() -> LocalAuthAvailability { avail }

    func authenticate(reason: String) throws -> ApprovalAuthMethod {
        callCount += 1
        lastReason = reason
        if let errorToThrow {
            throw errorToThrow
        }
        return resultMethod
    }
}

private final class MockRemoteApprovalChannel: RemoteApprovalChannel, @unchecked Sendable {
    var channelName: String
    var isAvailable: Bool
    var decisionToReturn: ApprovalDecision
    var callCount = 0
    var lastRequest: ApprovalRequest?

    init(
        channelName: String = "iPhone Face ID (Device Key)",
        isAvailable: Bool = true,
        decisionToReturn: ApprovalDecision = .approved(
            method: .remoteIOSDeviceKey,
            cacheEligible: true,
            grantedAt: Date(timeIntervalSince1970: 1_800_000_000),
            deviceName: "Owner iPhone"
        )
    ) {
        self.channelName = channelName
        self.isAvailable = isAvailable
        self.decisionToReturn = decisionToReturn
    }

    func requestApproval(_ request: ApprovalRequest) throws -> ApprovalDecision {
        callCount += 1
        lastRequest = request
        return decisionToReturn
    }
}

@Suite("Approval Coordinator, Remote Unlock & Doctor")
struct ApprovalCoordinatorTests {
    private final class MutableClock: @unchecked Sendable {
        var current: Date
        init(_ initial: Date = Date(timeIntervalSince1970: 1_800_000_000)) {
            self.current = initial
        }
    }

    @Test("UnlockCoordinator caches standard keys for 5 minutes and always re-prompts for strict/one-time keys")
    func sessionCacheAndStrictBypass() throws {
        let clock = MutableClock()
        let local = MockLocalAuthenticator()
        let coordinator = UnlockCoordinator(
            localAuthenticator: local,
            cache: SessionApprovalCache(ttl: 300),
            autoCacheLocalStandardAuth: true,
            now: { clock.current }
        )

        // First standard request -> prompts Touch ID
        let req1 = ApprovalRequest(keys: ["OPENAI_API_KEY", "GITHUB_TOKEN"], requiredAuthLevel: .standard, createdAt: clock.current)
        let dec1 = try coordinator.authorize(req1)
        #expect(dec1.isApproved)
        #expect(local.callCount == 1)

        // Second request within 5 minutes -> served from session cache (0 new prompts)
        clock.current = clock.current.addingTimeInterval(120)
        let dec2 = try coordinator.authorize(ApprovalRequest(keys: ["OPENAI_API_KEY"], requiredAuthLevel: .standard, createdAt: clock.current))
        if case let .approved(method, _, _, _) = dec2 {
            #expect(method == .cachedSession)
        } else {
            Issue.record("Expected cached session approval")
        }
        #expect(local.callCount == 1)

        // Strict request MUST bypass cache even within 5 minutes
        let decStrict = try coordinator.authorize(ApprovalRequest(keys: ["OPENAI_API_KEY"], requiredAuthLevel: .strict, createdAt: clock.current))
        #expect(decStrict.isApproved)
        #expect(local.callCount == 2)

        // After 5-minute TTL expires -> re-prompts
        clock.current = clock.current.addingTimeInterval(200)
        let decExpired = try coordinator.authorize(ApprovalRequest(keys: ["OPENAI_API_KEY"], requiredAuthLevel: .standard, createdAt: clock.current))
        #expect(decExpired.isApproved)
        #expect(local.callCount == 3)
    }

    @Test("UnlockCoordinator routes to remote iPhone Face ID when local Mac is locked/unavailable")
    func remoteIPhoneUnlockFallback() throws {
        let clock = MutableClock()
        let lockedMac = MockLocalAuthenticator(available: false, biometryKind: "touch_id")
        let iphone = MockRemoteApprovalChannel(
            decisionToReturn: .approved(
                method: .remoteIOSDeviceKey,
                cacheEligible: true,
                grantedAt: clock.current,
                deviceName: "Owner iPhone"
            )
        )
        let coordinator = UnlockCoordinator(
            localAuthenticator: lockedMac,
            remoteChannel: iphone,
            now: { clock.current }
        )

        let decision = try coordinator.authorize(
            ApprovalRequest(
                keys: ["DEPLOY_KEY"],
                commandSummary: "swift test",
                requiredAuthLevel: .standard,
                allowRemoteUnlock: true,
                createdAt: clock.current
            )
        )

        #expect(lockedMac.callCount == 0)
        #expect(iphone.callCount == 1)
        if case let .approved(method, _, _, deviceName) = decision {
            #expect(method == .remoteIOSDeviceKey)
            #expect(deviceName == "Owner iPhone")
        } else {
            Issue.record("Expected remote iOS device key approval")
        }
    }

    @Test("AppRunner batches multi-key run approval into one prompt and does not consume one-time key on denial")
    func appRunnerBatchApprovalAndDenialSafety() throws {
        let store = InMemorySecretStore()
        try store.set(name: "KEY_A", secret: "secret-a-12345")
        try store.set(name: "KEY_B", secret: "secret-b-67890")
        try store.set(name: "ONCE_KEY", secret: "one-time-secret-999", policy: SecretPolicy(oneTime: true))

        // 1. Batch approval succeeds with 1 prompt for 2 keys and emits zero-secret lifecycle events
        let localOK = MockLocalAuthenticator()
        let executor = MockProcessExecutor()
        let output = CapturedOutput()
        var events: [ApprovalEventPayload] = []
        let runner = AppRunner(
            store: store,
            executor: executor,
            output: output,
            authorizer: UnlockCoordinator(localAuthenticator: localOK),
            approvalEventObserver: { events.append($0) }
        )

        #expect(runner.run(arguments: ["run", "--keys", "KEY_A,KEY_B", "--", "true"]) == 0)
        #expect(localOK.callCount == 1)
        #expect(executor.invocations.count == 1)
        #expect(events.map(\.event) == [.pending, .granted])
        #expect(events[1].method == .localBiometrics)

        // 2. Denial returns deterministic AgentExitCode.approvalDenied (5) and must NOT decrypt or consume --once key
        let localDenied = MockLocalAuthenticator(errorToThrow: LocalAuthError.cancelled)
        let deniedOut = CapturedOutput()
        let deniedExec = MockProcessExecutor()
        let deniedRunner = AppRunner(
            store: store,
            executor: deniedExec,
            output: deniedOut,
            authorizer: UnlockCoordinator(localAuthenticator: localDenied)
        )
        let getBefore = store.getCallCount
        #expect(deniedRunner.run(arguments: ["run", "-k", "ONCE_KEY", "--", "true"]) == AgentExitCode.approvalDenied.rawValue)
        #expect(deniedExec.invocations.isEmpty)
        #expect(store.getCallCount == getBefore)
        #expect(store.entries["ONCE_KEY"] != nil)
        #expect(deniedOut.stderr.contains("Secret access denied"))

        // 3. Remote timeout returns deterministic AgentExitCode.approvalTimeout (6)
        let lockedMac = MockLocalAuthenticator(available: false)
        let timedOutRemote = MockRemoteApprovalChannel(isAvailable: true, decisionToReturn: .timedOut)
        let timeoutRunner = AppRunner(
            store: store,
            executor: MockProcessExecutor(),
            output: CapturedOutput(),
            authorizer: UnlockCoordinator(localAuthenticator: lockedMac, remoteChannel: timedOutRemote)
        )
        #expect(timeoutRunner.run(arguments: ["run", "-k", "KEY_A", "--", "true"]) == AgentExitCode.approvalTimeout.rawValue)

        // 4. Structured --json for list and status with deterministic exit codes + next_action
        let listOut = CapturedOutput()
        let listRunner = AppRunner(store: store, output: listOut)
        #expect(listRunner.run(arguments: ["list", "--json"]) == 0)
        #expect(listOut.stdout.contains("\"count\":3"))
        #expect(!listOut.stdout.contains("secret-a-12345"))

        let missingOut = CapturedOutput()
        let missingRunner = AppRunner(store: store, output: missingOut)
        #expect(missingRunner.run(arguments: ["status", "NO_SUCH_KEY", "--json"]) == AgentExitCode.missingSecret.rawValue)
        #expect(missingOut.stdout.contains("\"error\":\"missing_secret\""))
        #expect(missingOut.stdout.contains("\"next_action\":\"kc-secret request NO_SUCH_KEY --gui\""))
    }

    @Test("doctor reports health, finalized defaults, and TOTP deprecation in text and JSON")
    func doctorOutputAndDeprecation() throws {
        let store = InMemorySecretStore()
        try store.set(name: "API_KEY", secret: "secret-value-12345")
        let authStore = InMemoryOwnerAuthStore(seed: Data([0x01, 0x02, 0x03]))
        let local = MockLocalAuthenticator(available: true, biometryKind: "touch_id")
        let remote = MockRemoteApprovalChannel(isAvailable: true)

        let textOut = CapturedOutput()
        let runner = AppRunner(
            store: store,
            authStore: authStore,
            output: textOut,
            localAuthenticator: local,
            remoteApprovalChannel: remote,
            remoteSettings: RemoteSecuritySettings()
        )

        #expect(runner.run(arguments: ["doctor"]) == 0)
        #expect(textOut.stdout.contains("kc-secret v2 doctor"))
        #expect(textOut.stdout.contains("Remote System Password Fallback: OFF (default)"))
        #expect(textOut.stdout.contains("DEPRECATED in v2"))
        #expect(textOut.stdout.contains("iPhone Face ID"))
        #expect(!textOut.stdout.contains("secret-value-12345"))

        let jsonOut = CapturedOutput()
        let jsonRunner = AppRunner(
            store: store,
            authStore: authStore,
            output: jsonOut,
            localAuthenticator: local,
            remoteApprovalChannel: remote,
            remoteSettings: RemoteSecuritySettings()
        )
        #expect(jsonRunner.run(arguments: ["doctor", "--json"]) == 0)
        let data = try #require(jsonOut.stdout.data(using: .utf8))
        let parsed = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(parsed["remote_system_password_fallback"] as? Bool == false)
        #expect(parsed["remote_ios_unlock_enabled"] as? Bool == true)
        #expect(parsed["remote_unlock_channel_ready"] as? Bool == true)
        #expect(parsed["default_transport"] as? String == "swiftail_in_process")
        #expect(parsed["legacy_totp_deprecated"] as? Bool == true)
        #expect(parsed["standard_session_cache_seconds"] as? Int == 300)

        let swiftailCfg = SwiftailTransportConfiguration()
        #expect(swiftailCfg.enableAutomaticACMETLS)
        #expect(swiftailCfg.enableLoopbackBridge)
        #expect(swiftailCfg.requireWhoIsVerification)

        // Legacy auth status emits deprecation notice on stderr while remaining exit 0
        let authOut = CapturedOutput()
        let authRunner = AppRunner(store: store, authStore: authStore, output: authOut)
        #expect(authRunner.run(arguments: ["auth", "status"]) == 0)
        #expect(authOut.stderr.contains("deprecated in v2"))
    }
}

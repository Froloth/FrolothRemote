import Foundation
import KcSecretCore
import Testing

@Suite("AppRunner End-to-End")
struct AppRunnerTests {
    private struct TestAllowAuthorizer: ApprovalAuthorizer {
        func authorize(_ request: ApprovalRequest) throws -> ApprovalDecision {
            .approved(method: .localBiometrics, cacheEligible: false, grantedAt: request.createdAt, deviceName: nil)
        }
    }

    private final class MutableClock {
        var current: Date
        init(_ initial: Date = Date(timeIntervalSince1970: 1_764_469_617)) {
            self.current = initial
        }
    }

    private func makeFixture(
        clipboard: String? = nil,
        isTTY: Bool = false,
        passphraseValue: String = "",
        guiResponse: String = "",
        guiError: Error? = nil,
        clock: MutableClock = MutableClock()
    ) -> (
        runner: AppRunner,
        store: InMemorySecretStore,
        clipboard: MockClipboard,
        input: MockSecretInput,
        guiPrompt: MockSecurePrompt,
        executor: MockProcessExecutor,
        output: CapturedOutput,
        clock: MutableClock
    ) {
        let store = InMemorySecretStore(now: { clock.current })
        let clip = MockClipboard(content: clipboard)
        let input = MockSecretInput(isStdinTTY: isTTY, passphraseValue: passphraseValue)
        let guiPrompt = MockSecurePrompt(responseValue: guiResponse, errorToThrow: guiError)
        let executor = MockProcessExecutor()
        let output = CapturedOutput()
        let runner = AppRunner(
            store: store,
            clipboard: clip,
            input: input,
            securePrompt: guiPrompt,
            executor: executor,
            output: output,
            authorizer: TestAllowAuthorizer(),
            now: { clock.current }
        )
        return (runner, store, clip, input, guiPrompt, executor, output, clock)
    }

    @Test("import-clipboard trims, stores, clears clipboard, and prints only masked output")
    func importClipboardSuccessAndClear() throws {
        let secret = "AIzaSyDummyExampleKeyValue123456789tNsg"
        let fx = makeFixture(clipboard: "  \(secret)\n")

        let code = fx.runner.run(arguments: ["import-clipboard", "GEMINI_API_KEY", "--prefix", "AIza"])

        #expect(code == 0)
        #expect(try fx.store.get(name: "GEMINI_API_KEY") == secret)
        #expect(fx.clipboard.clearCallCount == 1)
        #expect(fx.clipboard.content == nil)
        #expect(fx.output.stdout == "Saved GEMINI_API_KEY to macOS Keychain (AIza...tNsg, 39 bytes). Clipboard cleared.")
        #expect(!fx.output.stdout.contains(secret))
        #expect(!fx.output.stderr.contains(secret))
    }

    @Test("import-clipboard with --keep-clipboard leaves clipboard intact")
    func importClipboardKeep() throws {
        let secret = "sk-1234567890abcdef"
        let fx = makeFixture(clipboard: secret)

        let code = fx.runner.run(arguments: ["import-clipboard", "OPENAI_API_KEY", "--keep-clipboard"])

        #expect(code == 0)
        #expect(fx.clipboard.clearCallCount == 0)
        #expect(fx.clipboard.content == secret)
        #expect(fx.output.stdout.contains("Clipboard kept."))
        #expect(!fx.output.stdout.contains(secret))
    }

    @Test("import-clipboard fails on empty clipboard or prefix mismatch without storing or leaking")
    func importClipboardFailures() throws {
        let emptyFx = makeFixture(clipboard: "   \n\t ")
        #expect(emptyFx.runner.run(arguments: ["import-clipboard", "MY_KEY"]) == 1)
        #expect(emptyFx.store.entries.isEmpty)

        let secret = "wrong-prefix-secret-value-12345"
        let prefixFx = makeFixture(clipboard: secret)
        #expect(prefixFx.runner.run(arguments: ["import-clipboard", "MY_KEY", "--prefix", "AIza"]) == 1)
        #expect(prefixFx.store.entries.isEmpty)
        #expect(prefixFx.clipboard.clearCallCount == 0)
        #expect(!prefixFx.output.stderr.contains(secret))
        #expect(!prefixFx.output.stdout.contains(secret))
    }

    @Test("set blocks non-TTY stdin and accepts interactive TTY or --gui")
    func setSecurityBoundary() throws {
        let secret = "ghp_1234567890abcdefghij"

        // Non-TTY without --gui is blocked
        let nonTTYFx = makeFixture(isTTY: false, passphraseValue: secret)
        #expect(nonTTYFx.runner.run(arguments: ["set", "GITHUB_TOKEN"]) == 1)
        #expect(nonTTYFx.store.entries.isEmpty)
        #expect(nonTTYFx.output.stderr.contains("Non-TTY piped input is blocked"))

        // Interactive TTY uses no-echo readpassphrase
        let ttyFx = makeFixture(isTTY: true, passphraseValue: secret)
        #expect(ttyFx.runner.run(arguments: ["set", "GITHUB_TOKEN"]) == 0)
        #expect(ttyFx.input.readPassphraseCallCount == 1)
        #expect(ttyFx.input.lastPrompt == "Enter secret for GITHUB_TOKEN: ")
        #expect(try ttyFx.store.get(name: "GITHUB_TOKEN") == secret)
        #expect(!ttyFx.output.stdout.contains(secret))

        // Native --gui prompt works even when stdin is non-TTY
        let guiFx = makeFixture(isTTY: false, guiResponse: secret)
        #expect(guiFx.runner.run(arguments: ["set", "GITHUB_TOKEN", "--gui"]) == 0)
        #expect(guiFx.guiPrompt.callCount == 1)
        #expect(guiFx.guiPrompt.lastKeyName == "GITHUB_TOKEN")
        #expect(try guiFx.store.get(name: "GITHUB_TOKEN") == secret)
        #expect(!guiFx.output.stdout.contains(secret))
    }

    @Test("request passes reason to --gui prompt and handles user cancellation")
    func requestBehavior() throws {
        let secret = "dummy-request-token-987654321"
        let okFx = makeFixture(isTTY: false, guiResponse: secret)
        let okCode = okFx.runner.run(arguments: [
            "request",
            "SERVICE_TOKEN",
            "--reason",
            "Deploy release artifact",
            "--gui",
            "--once",
        ])
        #expect(okCode == 0)
        #expect(okFx.guiPrompt.lastKeyName == "SERVICE_TOKEN")
        #expect(okFx.guiPrompt.lastReason == "Deploy release artifact")
        #expect(try okFx.store.get(name: "SERVICE_TOKEN") == secret)
        #expect(okFx.output.stdout.contains("one-time"))
        #expect(!okFx.output.stdout.contains(secret))

        let cancelFx = makeFixture(isTTY: false, guiError: SecurePromptError.cancelled)
        #expect(cancelFx.runner.run(arguments: ["request", "SERVICE_TOKEN", "--gui"]) == 1)
        #expect(cancelFx.store.entries.isEmpty)
        #expect(cancelFx.output.stderr.contains("cancelled"))
    }

    @Test("set rejects empty secret, --stdin flag, and secret passed via CLI args")
    func setRejections() {
        let emptyFx = makeFixture(isTTY: true, passphraseValue: "\n")
        #expect(emptyFx.runner.run(arguments: ["set", "EMPTY_KEY"]) == 1)
        #expect(emptyFx.store.entries.isEmpty)

        let stdinFlagFx = makeFixture(isTTY: true, passphraseValue: "unused")
        #expect(stdinFlagFx.runner.run(arguments: ["set", "MY_KEY", "--stdin"]) == 2)
        #expect(stdinFlagFx.store.entries.isEmpty)

        let argFx = makeFixture()
        #expect(argFx.runner.run(arguments: ["set", "MY_KEY", "raw-secret-arg"]) == 2)
        #expect(argFx.store.entries.isEmpty)
    }

    @Test("run injects env mappings, FD secrets, and stdin secret")
    func runInjectsUniversalDelivery() throws {
        let fx = makeFixture()
        try fx.store.set(name: "KEY_A", secret: "secret-alpha-12345")
        try fx.store.set(name: "KEY_B", secret: "secret-beta-67890")
        try fx.store.set(name: "KEY_C", secret: "secret-gamma-11111")

        let code = fx.runner.run(arguments: [
            "run",
            "--secret", "KEY_A",
            "--env", "RENAMED_A",
            "--fd", "FD_B=KEY_B",
            "--stdin-secret", "KEY_C",
            "--",
            "swift",
            "--version",
        ])

        #expect(code == 0)
        #expect(fx.executor.invocations.count == 1)
        #expect(fx.executor.invocations[0] == MockProcessExecutor.Invocation(
            command: "swift",
            arguments: ["--version"],
            delivery: SecretDelivery(
                environment: ["RENAMED_A": "secret-alpha-12345"],
                fileDescriptors: [FileDescriptorSecret(envVar: "FD_B", secret: "secret-beta-67890")],
                stdinSecret: "secret-gamma-11111"
            )
        ))
    }

    @Test("run enforces TTL expiration and purges expired keys before exec")
    func runEnforcesTTL() throws {
        let clock = MutableClock(Date(timeIntervalSince1970: 1_700_000_000))
        let fx = makeFixture(isTTY: true, passphraseValue: "ephemeral-secret-value-123", clock: clock)

        #expect(fx.runner.run(arguments: ["request", "TEMP_TOKEN", "--ttl", "60"]) == 0)

        // Advance 30s -> still valid
        clock.current = Date(timeIntervalSince1970: 1_700_000_030)
        #expect(fx.runner.run(arguments: ["run", "-k", "TEMP_TOKEN", "--", "true"]) == 0)
        #expect(fx.executor.invocations.count == 1)

        // Advance past 60s -> expired & purged
        clock.current = Date(timeIntervalSince1970: 1_700_000_061)
        #expect(fx.runner.run(arguments: ["run", "-k", "TEMP_TOKEN", "--", "true"]) == 1)
        #expect(fx.executor.invocations.count == 1)
        #expect(fx.store.entries["TEMP_TOKEN"] == nil)
        #expect(fx.output.stderr.contains("Expired key(s) purged"))
    }

    @Test("run consumes one-time secrets exactly once")
    func runConsumesOneTimeSecret() throws {
        let fx = makeFixture(isTTY: true, passphraseValue: "one-time-handoff-secret-999")

        #expect(fx.runner.run(arguments: ["request", "ONE_SHOT", "--once"]) == 0)
        #expect(fx.runner.run(arguments: ["run", "-k", "ONE_SHOT", "--", "true"]) == 0)
        #expect(fx.executor.invocations.count == 1)
        #expect(fx.store.entries["ONE_SHOT"] == nil)

        // Second run must fail because secret was consumed
        #expect(fx.runner.run(arguments: ["run", "-k", "ONE_SHOT", "--", "true"]) == 1)
        #expect(fx.executor.invocations.count == 1)
    }

    @Test("run fails cleanly with exit code 1 before exec if any key is missing")
    func runFailsWhenKeyMissing() throws {
        let fx = makeFixture()
        try fx.store.set(name: "KEY_A", secret: "secret-alpha-12345", policy: SecretPolicy(oneTime: true))

        let code = fx.runner.run(arguments: [
            "run",
            "--keys", "KEY_A,MISSING_KEY",
            "--",
            "echo",
            "should-not-run",
        ])

        #expect(code == 1)
        #expect(fx.executor.invocations.isEmpty)
        // One-time KEY_A must NOT be consumed when another key is missing
        #expect(fx.store.entries["KEY_A"] != nil)
        #expect(fx.output.stderr.contains("MISSING_KEY"))
        #expect(!fx.output.stderr.contains("secret-alpha-12345"))
    }

    @Test("status prints masked preview, byte length, and timestamp, or exits 1 when missing")
    func statusBehavior() throws {
        let secret = "AIzaSyDummyExampleKeyValue123456789tNsg"
        let fx = makeFixture()
        try fx.store.set(name: "GEMINI_API_KEY", secret: secret)

        let okCode = fx.runner.run(arguments: ["status", "GEMINI_API_KEY"])
        #expect(okCode == 0)
        #expect(fx.output.stdout.contains("Key: GEMINI_API_KEY"))
        #expect(fx.output.stdout.contains("Value: AIza...tNsg"))
        #expect(fx.output.stdout.contains("Length: 39 bytes"))
        #expect(fx.output.stdout.contains("Modified: "))
        #expect(!fx.output.stdout.contains(secret))

        let missingCode = fx.runner.run(arguments: ["status", "NON_EXISTENT"])
        #expect(missingCode == 1)
    }

    @Test("list outputs stored key names and timestamps without reading secret payloads")
    func listDoesNotTouchSecrets() throws {
        let fx = makeFixture()
        try fx.store.set(name: "BETA_KEY", secret: "super-secret-beta-value", policy: SecretPolicy(oneTime: true))
        try fx.store.set(name: "ALPHA_KEY", secret: "super-secret-alpha-value")

        let code = fx.runner.run(arguments: ["list"])

        #expect(code == 0)
        #expect(fx.store.listCallCount == 1)
        #expect(fx.store.getCallCount == 0)
        #expect(fx.output.stdoutLines.count == 2)
        #expect(fx.output.stdoutLines[0].hasPrefix("ALPHA_KEY\t"))
        #expect(fx.output.stdoutLines[1].hasPrefix("BETA_KEY\t"))
        #expect(fx.output.stdoutLines[1].contains("[once]"))
        #expect(!fx.output.stdout.contains("super-secret"))
    }

    @Test("delete removes stored key and exits 1 when missing")
    func deleteBehavior() throws {
        let fx = makeFixture()
        try fx.store.set(name: "TEMP_KEY", secret: "temporary-secret-value")

        #expect(fx.runner.run(arguments: ["delete", "TEMP_KEY"]) == 0)
        #expect(fx.store.entries["TEMP_KEY"] == nil)
        #expect(fx.runner.run(arguments: ["delete", "TEMP_KEY"]) == 1)
    }

    @Test("--help exits 0 and prints usage")
    func helpBehavior() {
        let fx = makeFixture()
        #expect(fx.runner.run(arguments: ["--help"]) == 0)
        #expect(fx.output.stdout.contains("kc-secret"))
        #expect(fx.output.stdout.contains("request"))
        #expect(fx.output.stdout.contains("--stdin-secret"))
    }
}

import Foundation
import KcSecretCore
import Testing

@Suite("AppRunner End-to-End")
struct AppRunnerTests {
    private func makeFixture(
        clipboard: String? = nil,
        isTTY: Bool = false,
        stdinValue: String = "",
        passphraseValue: String = ""
    ) -> (
        runner: AppRunner,
        store: InMemorySecretStore,
        clipboard: MockClipboard,
        input: MockSecretInput,
        executor: MockProcessExecutor,
        output: CapturedOutput
    ) {
        let store = InMemorySecretStore()
        let clip = MockClipboard(content: clipboard)
        let input = MockSecretInput(
            isStdinTTY: isTTY,
            stdinValue: stdinValue,
            passphraseValue: passphraseValue
        )
        let executor = MockProcessExecutor()
        let output = CapturedOutput()
        let runner = AppRunner(
            store: store,
            clipboard: clip,
            input: input,
            executor: executor,
            output: output
        )
        return (runner, store, clip, input, executor, output)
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

    @Test("set reads from stdin when --stdin or non-TTY and uses readpassphrase on TTY")
    func setBehavior() throws {
        let secret = "ghp_1234567890abcdefghij"
        let stdinFx = makeFixture(isTTY: true, stdinValue: "\(secret)\r\n")
        let code1 = stdinFx.runner.run(arguments: ["set", "GITHUB_TOKEN", "--stdin"])
        #expect(code1 == 0)
        #expect(stdinFx.input.readStdinCallCount == 1)
        #expect(stdinFx.input.readPassphraseCallCount == 0)
        #expect(try stdinFx.store.get(name: "GITHUB_TOKEN") == secret)
        #expect(!stdinFx.output.stdout.contains(secret))

        let ttyFx = makeFixture(isTTY: true, passphraseValue: secret)
        let code2 = ttyFx.runner.run(arguments: ["set", "GITHUB_TOKEN"])
        #expect(code2 == 0)
        #expect(ttyFx.input.readStdinCallCount == 0)
        #expect(ttyFx.input.readPassphraseCallCount == 1)
        #expect(ttyFx.input.lastPrompt == "Enter secret for GITHUB_TOKEN: ")
        #expect(try ttyFx.store.get(name: "GITHUB_TOKEN") == secret)
        #expect(!ttyFx.output.stdout.contains(secret))
    }

    @Test("set rejects empty secret and rejects secret passed via CLI args")
    func setRejections() {
        let emptyFx = makeFixture(isTTY: false, stdinValue: "\n")
        #expect(emptyFx.runner.run(arguments: ["set", "EMPTY_KEY"]) == 1)
        #expect(emptyFx.store.entries.isEmpty)

        let argFx = makeFixture()
        #expect(argFx.runner.run(arguments: ["set", "MY_KEY", "raw-secret-arg"]) == 2)
        #expect(argFx.store.entries.isEmpty)
    }

    @Test("run injects resolved keys into child process environment")
    func runInjectsSecrets() throws {
        let fx = makeFixture()
        try fx.store.set(name: "KEY_A", secret: "secret-alpha-12345")
        try fx.store.set(name: "KEY_B", secret: "secret-beta-67890")

        let code = fx.runner.run(arguments: [
            "run",
            "-k", "KEY_A",
            "--keys", "KEY_B",
            "--",
            "swift",
            "--version",
        ])

        #expect(code == 0)
        #expect(fx.executor.invocations.count == 1)
        #expect(fx.executor.invocations[0] == MockProcessExecutor.Invocation(
            command: "swift",
            arguments: ["--version"],
            environment: [
                "KEY_A": "secret-alpha-12345",
                "KEY_B": "secret-beta-67890",
            ]
        ))
    }

    @Test("run fails cleanly with exit code 1 before exec if any key is missing")
    func runFailsWhenKeyMissing() throws {
        let fx = makeFixture()
        try fx.store.set(name: "KEY_A", secret: "secret-alpha-12345")

        let code = fx.runner.run(arguments: [
            "run",
            "--keys", "KEY_A,MISSING_KEY",
            "--",
            "echo",
            "should-not-run",
        ])

        #expect(code == 1)
        #expect(fx.executor.invocations.isEmpty)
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
        try fx.store.set(name: "BETA_KEY", secret: "super-secret-beta-value")
        try fx.store.set(name: "ALPHA_KEY", secret: "super-secret-alpha-value")

        let code = fx.runner.run(arguments: ["list"])

        #expect(code == 0)
        #expect(fx.store.listCallCount == 1)
        #expect(fx.store.getCallCount == 0)
        #expect(fx.output.stdoutLines.count == 2)
        #expect(fx.output.stdoutLines[0].hasPrefix("ALPHA_KEY\t"))
        #expect(fx.output.stdoutLines[1].hasPrefix("BETA_KEY\t"))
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
        #expect(fx.output.stdout.contains("import-clipboard"))
    }
}

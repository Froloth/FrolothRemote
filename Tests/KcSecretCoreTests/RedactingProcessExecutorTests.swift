import Foundation
import KcSecretCore
import Testing

@Suite("RedactingProcessExecutor Integration")
struct RedactingProcessExecutorTests {
    private final class LockedData: @unchecked Sendable {
        private let lock = NSLock()
        private var storage = Data()

        func append(_ data: Data) {
            lock.lock()
            defer { lock.unlock() }
            storage.append(data)
        }

        var string: String {
            lock.lock()
            defer { lock.unlock() }
            return String(decoding: storage, as: UTF8.self)
        }
    }

    @Test("Injects env var and redacts accidental secret echo on both stdout and stderr")
    func envInjectionWithRealtimeRedaction() throws {
        let dummySecret = "DUMMY_ENV_SECRET_ALPHA_0011223344"
        let stdoutBuf = LockedData()
        let stderrBuf = LockedData()
        let executor = RedactingProcessExecutor(
            writeStdoutData: { stdoutBuf.append($0) },
            writeStderrData: { stderrBuf.append($0) }
        )

        let delivery = SecretDelivery(environment: ["TEST_INJECTED_SECRET": dummySecret])
        let code = try executor.execute(
            command: "/bin/sh",
            arguments: [
                "-c",
                """
                printf 'len=%s val=%s\\n' "${#TEST_INJECTED_SECRET}" "$TEST_INJECTED_SECRET"
                printf 'err=%s\\n' "$TEST_INJECTED_SECRET" >&2
                """,
            ],
            delivery: delivery
        )

        #expect(code == 0)
        #expect(stdoutBuf.string == "len=\(dummySecret.count) val=[REDACTED]\n")
        #expect(stderrBuf.string == "err=[REDACTED]\n")
        #expect(!stdoutBuf.string.contains(dummySecret))
        #expect(!stderrBuf.string.contains(dummySecret))
    }

    @Test("Injects secret via anonymous pipe FD without temp files and redacts output")
    func fdInjectionAndRedaction() throws {
        let dummySecret = "DUMMY_FD_SECRET_BETA_5566778899"
        let stdoutBuf = LockedData()
        let stderrBuf = LockedData()
        let executor = RedactingProcessExecutor(
            writeStdoutData: { stdoutBuf.append($0) },
            writeStderrData: { stderrBuf.append($0) }
        )

        let delivery = SecretDelivery(
            fileDescriptors: [FileDescriptorSecret(envVar: "MY_SECRET_FD", secret: dummySecret)]
        )
        let code = try executor.execute(
            command: "/bin/sh",
            arguments: [
                "-c",
                """
                val=$(cat <&"$MY_SECRET_FD")
                printf 'fd_len=%s fd_val=%s\\n' "${#val}" "$val"
                """,
            ],
            delivery: delivery
        )

        #expect(code == 0)
        #expect(stdoutBuf.string == "fd_len=\(dummySecret.count) fd_val=[REDACTED]\n")
        #expect(!stdoutBuf.string.contains(dummySecret))
    }

    @Test("Injects secret via stdin pipe and redacts accidental echo")
    func stdinInjectionAndRedaction() throws {
        let dummySecret = "DUMMY_STDIN_SECRET_GAMMA_AABBCCDD"
        let stdoutBuf = LockedData()
        let stderrBuf = LockedData()
        let executor = RedactingProcessExecutor(
            writeStdoutData: { stdoutBuf.append($0) },
            writeStderrData: { stderrBuf.append($0) }
        )

        let delivery = SecretDelivery(stdinSecret: dummySecret)
        let code = try executor.execute(
            command: "/bin/sh",
            arguments: [
                "-c",
                """
                val=$(cat)
                printf 'stdin_len=%s stdin_val=%s\\n' "${#val}" "$val"
                """,
            ],
            delivery: delivery
        )

        #expect(code == 0)
        #expect(stdoutBuf.string == "stdin_len=\(dummySecret.count) stdin_val=[REDACTED]\n")
        #expect(!stdoutBuf.string.contains(dummySecret))
    }

    @Test("Propagates child exit codes and maps ENOENT to 127")
    func exitCodePropagation() throws {
        let executor = RedactingProcessExecutor(
            writeStdoutData: { _ in },
            writeStderrData: { _ in }
        )

        let exit42 = try executor.execute(
            command: "/bin/sh",
            arguments: ["-c", "exit 42"],
            delivery: SecretDelivery()
        )
        #expect(exit42 == 42)

        do {
            _ = try executor.execute(
                command: "/nonexistent/kc-secret-test-binary-xyz",
                arguments: [],
                delivery: SecretDelivery()
            )
            Issue.record("Expected spawnFailed error")
        } catch let error as ProcessExecutionError {
            #expect(error.suggestedExitCode == 127)
        }
    }
}

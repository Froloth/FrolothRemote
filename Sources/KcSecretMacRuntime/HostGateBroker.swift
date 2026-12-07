#if os(macOS)
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol

public struct HostGateCommandOutput: Equatable, Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String = "") {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

/// Abstraction for running unprivileged host gate probes and privileged `sudo -S -k -p ""` commands.
/// Production uses `RedactingHostGateCommandExecutor`; unit tests inject a mock so real host state is never mutated.
public protocol HostGateCommandExecuting: Sendable {
    func runUnprivileged(executable: String, arguments: [String]) throws -> HostGateCommandOutput
    func runPrivilegedSudo(arguments: [String], passwordData: inout Data) throws -> HostGateCommandOutput
}

public enum HostGateBrokerError: Error, Equatable, CustomStringConvertible {
    case statusProbeFailed(exitCode: Int32, stderr: String)
    case emptyAdminPassword
    case invalidAdminPassword
    case sudoAuthenticationFailed
    case privilegedCommandFailed(exitCode: Int32, redactedOutput: String)
    case postVerificationFailed(action: String)

    public var description: String {
        switch self {
        case let .statusProbeFailed(code, stderr):
            let detail = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return "Failed to inspect host gate status (exit \(code))\(detail.isEmpty ? "" : ": \(detail)")."
        case .emptyAdminPassword:
            return "Admin password secret is empty; refusing to invoke sudo."
        case .invalidAdminPassword:
            return "Admin password must not contain newline or NUL characters."
        case .sudoAuthenticationFailed:
            return "macOS sudo rejected the submitted admin password (incorrect password or user lacks sudo privileges)."
        case let .privilegedCommandFailed(code, output):
            let detail = output.trimmingCharacters(in: .whitespacesAndNewlines)
            return "Privileged host gate command failed (exit \(code))\(detail.isEmpty ? "" : ": \(detail)")."
        case let .postVerificationFailed(action):
            return "Host gate command exited 0 but post-execution status did not confirm '\(action)'."
        }
    }
}

/// Production `HostGateCommandExecuting` backed by `RedactingProcessExecutor`.
/// Never passes secrets in argv or environment, always passes `-S -k -p ""` to `/usr/bin/sudo`,
/// redacts stdout/stderr in real time, and overwrites the password buffer with `MemoryZeroizer.zeroize`.
public struct RedactingHostGateCommandExecutor: HostGateCommandExecuting {
    public static let sudoExecutable = "/usr/bin/sudo"
    public static let xcrunExecutable = "/usr/bin/xcrun"

    public init() {}

    public func runUnprivileged(executable: String, arguments: [String]) throws -> HostGateCommandOutput {
        final class OutputBox: @unchecked Sendable {
            let lock = NSLock()
            var stdout = Data()
            var stderr = Data()
        }
        let box = OutputBox()
        let executor = RedactingProcessExecutor(
            writeStdoutData: { data in
                box.lock.lock()
                box.stdout.append(data)
                box.lock.unlock()
            },
            writeStderrData: { data in
                box.lock.lock()
                box.stderr.append(data)
                box.lock.unlock()
            }
        )
        let exitCode = try executor.execute(command: executable, arguments: arguments, delivery: SecretDelivery())
        box.lock.lock()
        let out = String(decoding: box.stdout, as: UTF8.self)
        let err = String(decoding: box.stderr, as: UTF8.self)
        box.lock.unlock()
        return HostGateCommandOutput(exitCode: exitCode, stdout: out, stderr: err)
    }

    public func runPrivilegedSudo(arguments: [String], passwordData: inout Data) throws -> HostGateCommandOutput {
        defer { MemoryZeroizer.zeroize(&passwordData) }
        guard !passwordData.isEmpty,
              let rawPassword = String(data: passwordData, encoding: .utf8),
              !rawPassword.isEmpty else {
            throw HostGateBrokerError.emptyAdminPassword
        }
        guard !rawPassword.unicodeScalars.contains(where: { $0 == "\n" || $0 == "\r" || $0.value == 0 }) else {
            throw HostGateBrokerError.invalidAdminPassword
        }

        // Append trailing newline for `sudo -S` stdin password reading; RedactingProcessExecutor
        // streams this through an anonymous pipe, closes EOF, scrubs the write buffer, and redacts output.
        let stdinPayload = rawPassword + "\n"

        final class OutputBox: @unchecked Sendable {
            let lock = NSLock()
            var stdout = Data()
            var stderr = Data()
        }
        let box = OutputBox()
        let executor = RedactingProcessExecutor(
            writeStdoutData: { data in
                box.lock.lock()
                box.stdout.append(data)
                box.lock.unlock()
            },
            writeStderrData: { data in
                box.lock.lock()
                box.stderr.append(data)
                box.lock.unlock()
            }
        )

        // Ensure `-S`, `-k`, `-p`, "" are ALWAYS the leading sudo flags regardless of caller arguments.
        let sudoArgs: [String]
        if arguments.prefix(4) == ["-S", "-k", "-p", ""] {
            sudoArgs = arguments
        } else {
            sudoArgs = ["-S", "-k", "-p", ""] + arguments
        }

        let delivery = SecretDelivery(
            environment: [:],
            fileDescriptors: [],
            stdinSecret: stdinPayload
        )
        let exitCode = try executor.execute(
            command: Self.sudoExecutable,
            arguments: sudoArgs,
            delivery: delivery
        )

        box.lock.lock()
        let out = String(decoding: box.stdout, as: UTF8.self)
        let err = String(decoding: box.stderr, as: UTF8.self)
        box.lock.unlock()
        return HostGateCommandOutput(exitCode: exitCode, stdout: out, stderr: err)
    }
}

/// Broker-side orchestrator for host permission gate inspection, canonicalization, zeroized sudo
/// execution, and post-execution verification.
public final class HostGateBroker: @unchecked Sendable {
    public static let defaultAdminSecretKeyName = "KC_SECRET_HOST_ADMIN_PASSWORD"

    public let executor: any HostGateCommandExecuting
    public let allowedRoots: [String]?
    private let now: @Sendable () -> Date

    public init(
        executor: any HostGateCommandExecuting = RedactingHostGateCommandExecutor(),
        allowedRoots: [String]? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.executor = executor
        self.allowedRoots = allowedRoots
        self.now = now
    }

    /// Runs unprivileged `/usr/bin/xcrun mcp-server status` and returns parsed `HostGateStatus`.
    public func inspectStatus() throws -> HostGateStatus {
        let output = try executor.runUnprivileged(
            executable: RedactingHostGateCommandExecutor.xcrunExecutable,
            arguments: ["mcp-server", "status"]
        )
        guard output.exitCode == 0 else {
            throw HostGateBrokerError.statusProbeFailed(exitCode: output.exitCode, stderr: output.stderr)
        }
        return HostGateStatusParser.parse(output.stdout, capturedAt: now())
    }

    /// Canonicalizes and validates `action` on the broker side (resolves symlinks, enforces directory & boundary).
    public func validateAction(_ action: HostGateAction, fileManager: FileManager = .default) throws -> HostGateAction {
        try HostGatePathValidator.validateAction(action, allowedRoots: allowedRoots, fileManager: fileManager)
    }

    /// Executes an already-approved, already-canonicalized `HostGateAction` via `/usr/bin/sudo -S -k -p ""`,
    /// immediately zeroizes `adminPasswordBytes`, and re-runs `/usr/bin/xcrun mcp-server status` to confirm effect.
    public func executeApproved(
        action: HostGateAction,
        adminPasswordBytes: inout Data
    ) throws -> (afterStatus: HostGateStatus, redactedOutput: String, verified: Bool) {
        defer { MemoryZeroizer.zeroize(&adminPasswordBytes) }
        guard !adminPasswordBytes.isEmpty else {
            throw HostGateBrokerError.emptyAdminPassword
        }
        if adminPasswordBytes.contains(where: { $0 == 0 || $0 == 0x0A || $0 == 0x0D }) {
            throw HostGateBrokerError.invalidAdminPassword
        }

        let execResult = try executor.runPrivilegedSudo(
            arguments: action.sudoArguments,
            passwordData: &adminPasswordBytes
        )

        let combined = [execResult.stdout, execResult.stderr]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "\n")

        guard execResult.exitCode == 0 else {
            let lower = combined.lowercased()
            if lower.contains("sorry, try again")
                || lower.contains("incorrect password")
                || lower.contains("not in the sudoers")
                || lower.contains("authentication failure") {
                throw HostGateBrokerError.sudoAuthenticationFailed
            }
            throw HostGateBrokerError.privilegedCommandFailed(
                exitCode: execResult.exitCode,
                redactedOutput: combined
            )
        }

        let afterStatus = try inspectStatus()
        let verified = afterStatus.isSatisfied(for: action)
        return (afterStatus: afterStatus, redactedOutput: combined, verified: verified)
    }
}
#endif

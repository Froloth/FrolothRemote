import Darwin
import Foundation
import KcSecretDomain

public struct FileDescriptorSecret: Equatable, Sendable {
    public let envVar: String
    public let secret: String

    public init(envVar: String, secret: String) {
        self.envVar = envVar
        self.secret = secret
    }
}

public struct SecretDelivery: Equatable, Sendable {
    public let environment: [String: String]
    public let fileDescriptors: [FileDescriptorSecret]
    public let stdinSecret: String?

    public init(
        environment: [String: String] = [:],
        fileDescriptors: [FileDescriptorSecret] = [],
        stdinSecret: String? = nil
    ) {
        self.environment = environment
        self.fileDescriptors = fileDescriptors
        self.stdinSecret = stdinSecret
    }

    /// All secret values delivered to the child process, used to configure
    /// real-time stdout/stderr redaction.
    public var redactionSecrets: [String] {
        var values: [String] = []
        values.append(contentsOf: environment.values)
        values.append(contentsOf: fileDescriptors.map(\.secret))
        if let stdinSecret {
            values.append(stdinSecret)
        }
        return values
    }
}

public enum ProcessExecutionError: Error, Equatable, CustomStringConvertible {
    case pipeFailed(errno: Int32, message: String)
    case spawnFailed(command: String, errno: Int32, message: String)

    public var description: String {
        switch self {
        case let .pipeFailed(code, message):
            return "Failed to create IPC pipe (errno \(code)): \(message)"
        case let .spawnFailed(command, _, message):
            return "Failed to execute '\(command)': \(message)"
        }
    }

    public var suggestedExitCode: Int32 {
        switch self {
        case .pipeFailed:
            return 1
        case let .spawnFailed(_, code, _):
            if code == ENOENT {
                return 127
            }
            if code == EACCES {
                return 126
            }
            return 1
        }
    }
}

public protocol ProcessExecutor {
    func execute(command: String, arguments: [String], delivery: SecretDelivery) throws -> Int32
}

/// Spawns the target command via `posix_spawnp` with injected environment variables,
/// anonymous read-only secret FDs, and/or stdin pipe, while streaming stdout and stderr
/// in real time through `StreamRedactor` so raw secrets are replaced with `[REDACTED]`.
public struct RedactingProcessExecutor: ProcessExecutor {
    private let writeStdoutData: @Sendable (Data) -> Void
    private let writeStderrData: @Sendable (Data) -> Void

    public init(
        writeStdoutData: (@Sendable (Data) -> Void)? = nil,
        writeStderrData: (@Sendable (Data) -> Void)? = nil
    ) {
        self.writeStdoutData = writeStdoutData ?? { data in
            Self.writeAll(fd: STDOUT_FILENO, data: data)
        }
        self.writeStderrData = writeStderrData ?? { data in
            Self.writeAll(fd: STDERR_FILENO, data: data)
        }
    }

    public func execute(command: String, arguments: [String], delivery: SecretDelivery) throws -> Int32 {
        let stdoutPipe = try Self.makePipe()
        let stderrPipe = try Self.makePipe()
        var stdinPipe: (read: Int32, write: Int32)?
        if delivery.stdinSecret != nil {
            stdinPipe = try Self.makePipe()
        }

        var fdPipes: [(envVar: String, secret: String, read: Int32, write: Int32)] = []
        var closeAllOnError = true
        defer {
            if closeAllOnError {
                Darwin.close(stdoutPipe.read)
                Darwin.close(stdoutPipe.write)
                Darwin.close(stderrPipe.read)
                Darwin.close(stderrPipe.write)
                if let stdinPipe {
                    Darwin.close(stdinPipe.read)
                    Darwin.close(stdinPipe.write)
                }
                for entry in fdPipes {
                    Darwin.close(entry.read)
                    Darwin.close(entry.write)
                }
            }
        }

        for fdSecret in delivery.fileDescriptors {
            let pair = try Self.makePipe()
            fdPipes.append((fdSecret.envVar, fdSecret.secret, pair.read, pair.write))
        }

        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        posix_spawn_file_actions_adddup2(&fileActions, stdoutPipe.write, STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&fileActions, stderrPipe.write, STDERR_FILENO)
        if let stdinPipe {
            posix_spawn_file_actions_adddup2(&fileActions, stdinPipe.read, STDIN_FILENO)
        } else {
            posix_spawn_file_actions_addinherit_np(&fileActions, STDIN_FILENO)
        }
        for entry in fdPipes {
            posix_spawn_file_actions_addinherit_np(&fileActions, entry.read)
        }

        var spawnAttrs: posix_spawnattr_t?
        posix_spawnattr_init(&spawnAttrs)
        defer { posix_spawnattr_destroy(&spawnAttrs) }
        let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)
        posix_spawnattr_setflags(&spawnAttrs, flags)

        var mergedEnv = ProcessInfo.processInfo.environment
        for (key, value) in delivery.environment {
            mergedEnv[key] = value
        }
        for entry in fdPipes {
            mergedEnv[entry.envVar] = String(entry.read)
        }

        let allArgs = [command] + arguments
        var cArgs: [UnsafeMutablePointer<CChar>?] = allArgs.map { strdup($0) }
        cArgs.append(nil)
        defer {
            for ptr in cArgs where ptr != nil {
                free(ptr)
            }
        }

        let envStrings = mergedEnv.map { "\($0.key)=\($0.value)" }
        var cEnv: [UnsafeMutablePointer<CChar>?] = envStrings.map { strdup($0) }
        cEnv.append(nil)
        defer {
            for ptr in cEnv where ptr != nil {
                if let ptr {
                    let len = strlen(ptr)
                    memset_s(ptr, len, 0, len)
                    free(ptr)
                }
            }
        }

        var childPID: pid_t = 0
        let spawnStatus = command.withCString { cCommand in
            posix_spawnp(&childPID, cCommand, &fileActions, &spawnAttrs, &cArgs, &cEnv)
        }

        guard spawnStatus == 0 else {
            let message = String(cString: strerror(spawnStatus))
            throw ProcessExecutionError.spawnFailed(command: command, errno: spawnStatus, message: message)
        }

        closeAllOnError = false

        // Parent closes child-side ends immediately.
        Darwin.close(stdoutPipe.write)
        Darwin.close(stderrPipe.write)
        if let stdinPipe {
            Darwin.close(stdinPipe.read)
        }
        for entry in fdPipes {
            Darwin.close(entry.read)
        }

        let ioGroup = DispatchGroup()
        let ioQueue = DispatchQueue.global(qos: .userInitiated)

        // Feed stdin secret (if configured) and close write end.
        if let stdinPipe, let stdinSecret = delivery.stdinSecret {
            let writeFD = stdinPipe.write
            let payload = Data(stdinSecret.utf8)
            ioGroup.enter()
            ioQueue.async {
                defer {
                    Darwin.close(writeFD)
                    ioGroup.leave()
                }
                Self.writeAll(fd: writeFD, data: payload)
            }
        }

        // Feed anonymous secret FDs and close their write ends so readers see EOF.
        for entry in fdPipes {
            let writeFD = entry.write
            let payload = Data(entry.secret.utf8)
            ioGroup.enter()
            ioQueue.async {
                defer {
                    Darwin.close(writeFD)
                    ioGroup.leave()
                }
                Self.writeAll(fd: writeFD, data: payload)
            }
        }

        let redactor = SecretRedactor(secrets: delivery.redactionSecrets)
        let stdoutSink = writeStdoutData
        let stderrSink = writeStderrData

        ioGroup.enter()
        ioQueue.async {
            defer {
                Darwin.close(stdoutPipe.read)
                ioGroup.leave()
            }
            Self.pumpRedacted(from: stdoutPipe.read, redactor: redactor, sink: stdoutSink)
        }

        ioGroup.enter()
        ioQueue.async {
            defer {
                Darwin.close(stderrPipe.read)
                ioGroup.leave()
            }
            Self.pumpRedacted(from: stderrPipe.read, redactor: redactor, sink: stderrSink)
        }

        var status: Int32 = 0
        while waitpid(childPID, &status, 0) < 0 {
            if errno == EINTR {
                continue
            }
            break
        }

        ioGroup.wait()

        // Decode waitpid status without C macros unavailable in Swift.
        let signal = status & 0x7F
        if signal == 0 {
            return (status >> 8) & 0xFF
        }
        return 128 + signal
    }

    private static func makePipe() throws -> (read: Int32, write: Int32) {
        var fds: [Int32] = [0, 0]
        if Darwin.pipe(&fds) != 0 {
            let code = errno
            throw ProcessExecutionError.pipeFailed(
                errno: code,
                message: String(cString: strerror(code))
            )
        }
        return (fds[0], fds[1])
    }

    private static func pumpRedacted(
        from readFD: Int32,
        redactor: SecretRedactor,
        sink: @Sendable (Data) -> Void
    ) {
        let stream = StreamRedactor(redactor: redactor)
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let bytesRead = Darwin.read(readFD, &buffer, buffer.count)
            if bytesRead > 0 {
                let chunk = Data(buffer[0..<bytesRead])
                let redacted = stream.process(chunk)
                if !redacted.isEmpty {
                    sink(redacted)
                }
            } else if bytesRead == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                break
            }
        }
        let tail = stream.finish()
        if !tail.isEmpty {
            sink(tail)
        }
    }

    private static func writeAll(fd: Int32, data: Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var totalWritten = 0
            while totalWritten < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: totalWritten), rawBuffer.count - totalWritten)
                if written > 0 {
                    totalWritten += written
                } else if written < 0, errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    }
}

import Darwin
import Foundation

public enum ProcessExecutionError: Error, Equatable, CustomStringConvertible {
    case setenvFailed(key: String, errno: Int32)
    case execFailed(command: String, errno: Int32, message: String)

    public var description: String {
        switch self {
        case let .setenvFailed(key, code):
            return "Failed to set environment variable '\(key)' (errno \(code))."
        case let .execFailed(command, _, message):
            return "Failed to execute '\(command)': \(message)"
        }
    }

    public var suggestedExitCode: Int32 {
        switch self {
        case .setenvFailed:
            return 1
        case let .execFailed(_, code, _):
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
    func execute(command: String, arguments: [String], environment: [String: String]) throws -> Int32
}

public struct PosixProcessExecutor: ProcessExecutor {
    public init() {}

    public func execute(command: String, arguments: [String], environment: [String: String]) throws -> Int32 {
        for (key, value) in environment {
            let status = key.withCString { cKey in
                value.withCString { cValue in
                    setenv(cKey, cValue, 1)
                }
            }
            if status != 0 {
                throw ProcessExecutionError.setenvFailed(key: key, errno: errno)
            }
        }

        let allArgs = [command] + arguments
        var cArgs: [UnsafeMutablePointer<CChar>?] = allArgs.map { strdup($0) }
        cArgs.append(nil)
        defer {
            for ptr in cArgs where ptr != nil {
                free(ptr)
            }
        }

        execvp(cArgs[0], &cArgs)
        let code = errno
        let message = String(cString: strerror(code))
        throw ProcessExecutionError.execFailed(command: command, errno: code, message: message)
    }
}

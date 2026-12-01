import Darwin
import Foundation

public enum SecretInputError: Error, Equatable, CustomStringConvertible {
    case failedToRead(String)
    case nonTTYBlocked

    public var description: String {
        switch self {
        case let .failedToRead(reason):
            return "Failed to read secret: \(reason)"
        case .nonTTYBlocked:
            return "Interactive TTY required. Non-TTY piped input is blocked; run in a terminal or pass '--gui' for the native macOS secure prompt."
        }
    }
}

public protocol SecretInputProvider {
    var isStdinTTY: Bool { get }
    func readPassphrase(prompt: String) throws -> String
}

public struct StandardSecretInputProvider: SecretInputProvider {
    public init() {}

    public var isStdinTTY: Bool {
        isatty(STDIN_FILENO) != 0
    }

    public func readPassphrase(prompt: String) throws -> String {
        guard isStdinTTY else {
            throw SecretInputError.nonTTYBlocked
        }

        let bufferSize = 16_384
        var buffer = [CChar](repeating: 0, count: bufferSize)
        defer {
            buffer.withUnsafeMutableBytes { rawBuffer in
                if let base = rawBuffer.baseAddress {
                    memset_s(base, rawBuffer.count, 0, rawBuffer.count)
                }
            }
        }

        let result = prompt.withCString { cPrompt in
            Darwin.readpassphrase(cPrompt, &buffer, bufferSize, RPP_ECHO_OFF)
        }
        guard result != nil else {
            let reason = String(cString: strerror(errno))
            throw SecretInputError.failedToRead(reason)
        }

        let utf8Bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        guard let value = String(bytes: utf8Bytes, encoding: .utf8) else {
            throw SecretInputError.failedToRead("input is not valid UTF-8.")
        }
        return Self.trimTrailingNewlines(value)
    }

    public static func trimTrailingNewlines(_ input: String) -> String {
        var scalars = input.unicodeScalars
        while let last = scalars.last, last == "\n" || last == "\r" {
            scalars.removeLast()
        }
        return String(scalars)
    }
}

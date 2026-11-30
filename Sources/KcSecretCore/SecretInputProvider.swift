import Darwin
import Foundation

public enum SecretInputError: Error, Equatable, CustomStringConvertible {
    case failedToRead(String)

    public var description: String {
        switch self {
        case let .failedToRead(reason):
            return "Failed to read secret: \(reason)"
        }
    }
}

public protocol SecretInputProvider {
    var isStdinTTY: Bool { get }
    func readFromStdin() throws -> String
    func readPassphrase(prompt: String) throws -> String
}

public struct StandardSecretInputProvider: SecretInputProvider {
    public init() {}

    public var isStdinTTY: Bool {
        isatty(STDIN_FILENO) != 0
    }

    public func readFromStdin() throws -> String {
        let data = FileHandle.standardInput.readDataToEndOfFile()
        guard let raw = String(data: data, encoding: .utf8) else {
            throw SecretInputError.failedToRead("stdin is not valid UTF-8.")
        }
        return Self.trimTrailingNewlines(raw)
    }

    public func readPassphrase(prompt: String) throws -> String {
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

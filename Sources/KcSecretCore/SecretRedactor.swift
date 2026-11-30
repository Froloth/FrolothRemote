import Foundation

/// Pure byte-level secret redactor that replaces every occurrence of registered
/// secret values with `[REDACTED]`.
public struct SecretRedactor: Sendable {
    public static let replacementBytes = Data("[REDACTED]".utf8)

    private let sortedPatterns: [Data]
    public let maxPatternLength: Int

    public init(secrets: [String]) {
        let uniqueNonEmpty = Set(secrets.filter { !$0.isEmpty })
        let patterns = uniqueNonEmpty
            .map { Data($0.utf8) }
            .filter { !$0.isEmpty }
            .sorted { lhs, rhs in
                if lhs.count != rhs.count {
                    return lhs.count > rhs.count
                }
                return lhs.lexicographicallyPrecedes(rhs)
            }
        self.sortedPatterns = patterns
        self.maxPatternLength = patterns.first?.count ?? 0
    }

    public var isEmpty: Bool {
        sortedPatterns.isEmpty
    }

    /// Redacts all occurrences of registered secrets in a complete `Data` buffer.
    public func redact(_ data: Data) -> Data {
        guard !sortedPatterns.isEmpty, !data.isEmpty else {
            return data
        }
        return redactBytes(Array(data), holdBackTail: false).emitted
    }

    /// Redacts all occurrences of registered secrets in a `String`.
    public func redact(_ text: String) -> String {
        guard !sortedPatterns.isEmpty, !text.isEmpty else {
            return text
        }
        let redacted = redact(Data(text.utf8))
        return String(decoding: redacted, as: UTF8.self)
    }

    /// Internal byte scanner used by both single-shot and streaming redaction.
    /// When `holdBackTail` is true, retains up to `maxPatternLength - 1` trailing
    /// bytes so a secret split across chunk boundaries can still be detected.
    func redactBytes(_ input: [UInt8], holdBackTail: Bool) -> (emitted: Data, remainder: [UInt8]) {
        guard !sortedPatterns.isEmpty, !input.isEmpty else {
            return (Data(input), [])
        }

        let holdBack = holdBackTail ? max(0, maxPatternLength - 1) : 0
        var output = Data()
        output.reserveCapacity(input.count)

        var index = 0
        let count = input.count

        while index < count {
            if let matchedLength = longestMatchLength(in: input, at: index) {
                output.append(Self.replacementBytes)
                index += matchedLength
                continue
            }

            if holdBack > 0, count - index <= holdBack {
                return (output, Array(input[index...]))
            }

            output.append(input[index])
            index += 1
        }

        return (output, [])
    }

    private func longestMatchLength(in bytes: [UInt8], at offset: Int) -> Int? {
        let remaining = bytes.count - offset
        for pattern in sortedPatterns {
            let length = pattern.count
            if length > remaining {
                continue
            }
            var matched = true
            for idx in 0..<length {
                if bytes[offset + idx] != pattern[idx] {
                    matched = false
                    break
                }
            }
            if matched {
                return length
            }
        }
        return nil
    }
}

/// Stateful streaming redactor that safely redacts secrets even when they are
/// split across arbitrary read chunk boundaries.
public final class StreamRedactor {
    private let redactor: SecretRedactor
    private var pending: [UInt8] = []

    public init(redactor: SecretRedactor) {
        self.redactor = redactor
    }

    public convenience init(secrets: [String]) {
        self.init(redactor: SecretRedactor(secrets: secrets))
    }

    /// Consumes the next chunk of bytes and returns the safely redactable prefix.
    public func process(_ chunk: Data) -> Data {
        guard !chunk.isEmpty else {
            return Data()
        }
        guard !redactor.isEmpty else {
            return chunk
        }
        pending.append(contentsOf: chunk)
        let result = redactor.redactBytes(pending, holdBackTail: true)
        pending = result.remainder
        return result.emitted
    }

    /// Flushes any remaining buffered bytes at EOF and clears internal state.
    public func finish() -> Data {
        guard !pending.isEmpty else {
            return Data()
        }
        let result = redactor.redactBytes(pending, holdBackTail: false)
        pending.removeAll(keepingCapacity: false)
        return result.emitted
    }
}

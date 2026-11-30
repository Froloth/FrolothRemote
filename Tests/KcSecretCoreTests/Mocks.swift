import Foundation
import KcSecretCore

final class InMemorySecretStore: SecretStore {
    struct Entry {
        var secret: String
        var createdAt: Date
        var modifiedAt: Date
    }

    var entries: [String: Entry] = [:]
    var getCallCount = 0
    var listCallCount = 0
    var now: () -> Date

    init(now: @escaping () -> Date = { Date(timeIntervalSince1970: 1_764_469_617) }) {
        self.now = now
    }

    func set(name: String, secret: String) throws {
        let timestamp = now()
        if var existing = entries[name] {
            existing.secret = secret
            existing.modifiedAt = timestamp
            entries[name] = existing
        } else {
            entries[name] = Entry(secret: secret, createdAt: timestamp, modifiedAt: timestamp)
        }
    }

    func get(name: String) throws -> String? {
        getCallCount += 1
        return entries[name]?.secret
    }

    func metadata(name: String) throws -> SecretMetadata? {
        guard let entry = entries[name] else {
            return nil
        }
        return SecretMetadata(
            name: name,
            byteCount: entry.secret.utf8.count,
            modifiedAt: entry.modifiedAt,
            createdAt: entry.createdAt
        )
    }

    func list() throws -> [SecretMetadata] {
        listCallCount += 1
        return entries.keys.sorted().compactMap { name in
            guard let entry = entries[name] else { return nil }
            return SecretMetadata(
                name: name,
                byteCount: nil,
                modifiedAt: entry.modifiedAt,
                createdAt: entry.createdAt
            )
        }
    }

    @discardableResult
    func delete(name: String) throws -> Bool {
        entries.removeValue(forKey: name) != nil
    }
}

final class MockClipboard: ClipboardProvider {
    var content: String?
    var clearCallCount = 0

    init(content: String? = nil) {
        self.content = content
    }

    func readString() -> String? {
        content
    }

    func clear() {
        clearCallCount += 1
        content = nil
    }
}

final class MockSecretInput: SecretInputProvider {
    var isStdinTTY: Bool
    var stdinValue: String
    var passphraseValue: String
    var readStdinCallCount = 0
    var readPassphraseCallCount = 0
    var lastPrompt: String?

    init(
        isStdinTTY: Bool = false,
        stdinValue: String = "",
        passphraseValue: String = ""
    ) {
        self.isStdinTTY = isStdinTTY
        self.stdinValue = stdinValue
        self.passphraseValue = passphraseValue
    }

    func readFromStdin() throws -> String {
        readStdinCallCount += 1
        return StandardSecretInputProvider.trimTrailingNewlines(stdinValue)
    }

    func readPassphrase(prompt: String) throws -> String {
        readPassphraseCallCount += 1
        lastPrompt = prompt
        return StandardSecretInputProvider.trimTrailingNewlines(passphraseValue)
    }
}

final class MockProcessExecutor: ProcessExecutor {
    struct Invocation: Equatable {
        let command: String
        let arguments: [String]
        let environment: [String: String]
    }

    var invocations: [Invocation] = []
    var returnCode: Int32 = 0
    var errorToThrow: Error?

    func execute(command: String, arguments: [String], environment: [String: String]) throws -> Int32 {
        invocations.append(
            Invocation(command: command, arguments: arguments, environment: environment)
        )
        if let errorToThrow {
            throw errorToThrow
        }
        return returnCode
    }
}

final class CapturedOutput: CLIOutput {
    var stdoutLines: [String] = []
    var stderrLines: [String] = []

    var stdout: String { stdoutLines.joined(separator: "\n") }
    var stderr: String { stderrLines.joined(separator: "\n") }

    func writeStdout(_ line: String) {
        stdoutLines.append(line)
    }

    func writeStderr(_ line: String) {
        stderrLines.append(line)
    }
}

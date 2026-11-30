import Foundation

public protocol CLIOutput {
    func writeStdout(_ line: String)
    func writeStderr(_ line: String)
}

public struct StandardCLIOutput: CLIOutput {
    public init() {}

    public func writeStdout(_ line: String) {
        if let data = "\(line)\n".data(using: .utf8) {
            FileHandle.standardOutput.write(data)
        }
    }

    public func writeStderr(_ line: String) {
        if let data = "\(line)\n".data(using: .utf8) {
            FileHandle.standardError.write(data)
        }
    }
}

public final class AppRunner {
    private let store: any SecretStore
    private let clipboard: any ClipboardProvider
    private let input: any SecretInputProvider
    private let executor: any ProcessExecutor
    private let output: any CLIOutput

    public init(
        store: any SecretStore = KeychainSecretStore(),
        clipboard: any ClipboardProvider = PasteboardClipboard(),
        input: any SecretInputProvider = StandardSecretInputProvider(),
        executor: any ProcessExecutor = PosixProcessExecutor(),
        output: any CLIOutput = StandardCLIOutput()
    ) {
        self.store = store
        self.clipboard = clipboard
        self.input = input
        self.executor = executor
        self.output = output
    }

    public func run(arguments: [String]) -> Int32 {
        let command: CLICommand
        do {
            command = try CLIParser.parse(arguments)
        } catch let error as CLIParseError {
            output.writeStderr("Error: \(error.description)")
            return error.exitCode
        } catch {
            output.writeStderr("Error: \(error)")
            return 2
        }

        do {
            return try execute(command)
        } catch let error as ProcessExecutionError {
            output.writeStderr("Error: \(error.description)")
            return error.suggestedExitCode
        } catch {
            output.writeStderr("Error: \(error)")
            return 1
        }
    }

    public func execute(_ command: CLICommand) throws -> Int32 {
        switch command {
        case .help:
            output.writeStdout(CLIParser.usageText)
            return 0

        case let .importClipboard(keyName, prefix, keepClipboard):
            return try handleImportClipboard(
                keyName: keyName,
                prefix: prefix,
                keepClipboard: keepClipboard
            )

        case let .set(keyName, fromStdin):
            return try handleSet(keyName: keyName, fromStdin: fromStdin)

        case let .run(keys, executable, arguments):
            return try handleRun(keys: keys, command: executable, arguments: arguments)

        case let .status(keyName):
            return try handleStatus(keyName: keyName)

        case .list:
            return try handleList()

        case let .delete(keyName):
            return try handleDelete(keyName: keyName)
        }
    }

    private func handleImportClipboard(
        keyName: String,
        prefix: String?,
        keepClipboard: Bool
    ) throws -> Int32 {
        guard let raw = clipboard.readString() else {
            output.writeStderr("Error: Clipboard does not contain text.")
            return 1
        }

        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            output.writeStderr("Error: Clipboard text is empty after trimming whitespace.")
            return 1
        }

        if let prefix, !trimmed.hasPrefix(prefix) {
            output.writeStderr("Error: Clipboard value does not start with required prefix '\(prefix)'.")
            return 1
        }

        try store.set(name: keyName, secret: trimmed)

        let clipboardNote: String
        if keepClipboard {
            clipboardNote = "Clipboard kept."
        } else {
            clipboard.clear()
            clipboardNote = "Clipboard cleared."
        }

        let masked = maskSecret(trimmed)
        let byteCount = trimmed.utf8.count
        output.writeStdout(
            "Saved \(keyName) to macOS Keychain (\(masked), \(byteCount) bytes). \(clipboardNote)"
        )
        return 0
    }

    private func handleSet(keyName: String, fromStdin: Bool) throws -> Int32 {
        let secret: String
        if fromStdin || !input.isStdinTTY {
            secret = try input.readFromStdin()
        } else {
            secret = try input.readPassphrase(prompt: "Enter secret for \(keyName): ")
        }

        guard !secret.isEmpty else {
            output.writeStderr("Error: Secret cannot be empty.")
            return 1
        }

        try store.set(name: keyName, secret: secret)

        let masked = maskSecret(secret)
        let byteCount = secret.utf8.count
        output.writeStdout("Saved \(keyName) to macOS Keychain (\(masked), \(byteCount) bytes).")
        return 0
    }

    private func handleRun(keys: [String], command: String, arguments: [String]) throws -> Int32 {
        var resolvedEnv: [String: String] = [:]
        var missingKeys: [String] = []

        for key in keys {
            if let value = try store.get(name: key) {
                resolvedEnv[key] = value
            } else {
                missingKeys.append(key)
            }
        }

        if !missingKeys.isEmpty {
            let joined = missingKeys.joined(separator: ", ")
            output.writeStderr("Error: Missing key(s) in macOS Keychain: \(joined)")
            return 1
        }

        return try executor.execute(
            command: command,
            arguments: arguments,
            environment: resolvedEnv
        )
    }

    private func handleStatus(keyName: String) throws -> Int32 {
        guard let meta = try store.metadata(name: keyName),
              let secret = try store.get(name: keyName)
        else {
            output.writeStderr("Key not found in macOS Keychain: \(keyName)")
            return 1
        }

        let masked = maskSecret(secret)
        let byteCount = meta.byteCount ?? secret.utf8.count
        let modified = Self.formatDate(meta.modifiedAt)

        output.writeStdout("Key: \(meta.name)")
        output.writeStdout("Value: \(masked)")
        output.writeStdout("Length: \(byteCount) bytes")
        output.writeStdout("Modified: \(modified)")
        return 0
    }

    private func handleList() throws -> Int32 {
        let items = try store.list()
        if items.isEmpty {
            output.writeStdout("No keys stored in macOS Keychain.")
            return 0
        }

        for item in items {
            let modified = Self.formatDate(item.modifiedAt)
            output.writeStdout("\(item.name)\t\(modified)")
        }
        return 0
    }

    private func handleDelete(keyName: String) throws -> Int32 {
        let deleted = try store.delete(name: keyName)
        if deleted {
            output.writeStdout("Deleted \(keyName) from macOS Keychain.")
            return 0
        } else {
            output.writeStderr("Key not found in macOS Keychain: \(keyName)")
            return 1
        }
    }

    private static func formatDate(_ date: Date?) -> String {
        guard let date else { return "unknown" }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
}

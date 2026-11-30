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
    private let securePrompt: any SecurePromptProvider
    private let executor: any ProcessExecutor
    private let output: any CLIOutput
    private let now: () -> Date

    public init(
        store: any SecretStore = KeychainSecretStore(),
        clipboard: any ClipboardProvider = PasteboardClipboard(),
        input: any SecretInputProvider = StandardSecretInputProvider(),
        securePrompt: any SecurePromptProvider = NativeSecurePromptProvider(),
        executor: any ProcessExecutor = RedactingProcessExecutor(),
        output: any CLIOutput = StandardCLIOutput(),
        now: @escaping () -> Date = { Date() }
    ) {
        self.store = store
        self.clipboard = clipboard
        self.input = input
        self.securePrompt = securePrompt
        self.executor = executor
        self.output = output
        self.now = now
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

        case let .importClipboard(keyName, prefix, keepClipboard, ttlSeconds, oneTime):
            return try handleImportClipboard(
                keyName: keyName,
                prefix: prefix,
                keepClipboard: keepClipboard,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime
            )

        case let .set(keyName, useGUI, ttlSeconds, oneTime):
            return try handleInteractiveStore(
                keyName: keyName,
                reason: nil,
                useGUI: useGUI,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime
            )

        case let .request(keyName, reason, useGUI, ttlSeconds, oneTime):
            return try handleInteractiveStore(
                keyName: keyName,
                reason: reason,
                useGUI: useGUI,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime
            )

        case let .run(envBindings, fdBindings, stdinKey, executable, arguments):
            return try handleRun(
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: executable,
                arguments: arguments
            )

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
        keepClipboard: Bool,
        ttlSeconds: Int?,
        oneTime: Bool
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

        let policy = makePolicy(ttlSeconds: ttlSeconds, oneTime: oneTime)
        try store.set(name: keyName, secret: trimmed, policy: policy)

        let clipboardNote: String
        if keepClipboard {
            clipboardNote = "Clipboard kept."
        } else {
            clipboard.clear()
            clipboardNote = "Clipboard cleared."
        }

        let masked = maskSecret(trimmed)
        let byteCount = trimmed.utf8.count
        let policySuffix = Self.formatPolicySuffix(policy)
        output.writeStdout(
            "Saved \(keyName) to macOS Keychain (\(masked), \(byteCount) bytes\(policySuffix)). \(clipboardNote)"
        )
        return 0
    }

    private func handleInteractiveStore(
        keyName: String,
        reason: String?,
        useGUI: Bool,
        ttlSeconds: Int?,
        oneTime: Bool
    ) throws -> Int32 {
        let secret: String
        if useGUI {
            secret = try securePrompt.promptSecret(keyName: keyName, reason: reason)
        } else {
            guard input.isStdinTTY else {
                output.writeStderr("Error: \(SecretInputError.nonTTYBlocked.description)")
                return 1
            }
            if let reason, !reason.isEmpty {
                output.writeStderr("Reason: \(reason)")
            }
            secret = try input.readPassphrase(prompt: "Enter secret for \(keyName): ")
        }

        guard !secret.isEmpty else {
            output.writeStderr("Error: Secret cannot be empty.")
            return 1
        }

        let policy = makePolicy(ttlSeconds: ttlSeconds, oneTime: oneTime)
        try store.set(name: keyName, secret: secret, policy: policy)

        let masked = maskSecret(secret)
        let byteCount = secret.utf8.count
        let policySuffix = Self.formatPolicySuffix(policy)
        output.writeStdout(
            "Saved \(keyName) to macOS Keychain (\(masked), \(byteCount) bytes\(policySuffix))."
        )
        return 0
    }

    private func handleRun(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String]
    ) throws -> Int32 {
        var uniqueKeys: [String] = []
        var seen = Set<String>()
        func registerKey(_ key: String) {
            if seen.insert(key).inserted {
                uniqueKeys.append(key)
            }
        }
        for binding in envBindings { registerKey(binding.keyName) }
        for binding in fdBindings { registerKey(binding.keyName) }
        if let stdinKey { registerKey(stdinKey) }

        let currentTime = now()
        var resolvedValues: [String: String] = [:]
        var missingKeys: [String] = []
        var expiredKeys: [String] = []
        var oneTimeKeys: [String] = []

        for key in uniqueKeys {
            guard let meta = try store.metadata(name: key) else {
                missingKeys.append(key)
                continue
            }
            if meta.policy.isExpired(asOf: currentTime) {
                _ = try store.delete(name: key)
                expiredKeys.append(key)
                continue
            }
            guard let value = try store.get(name: key) else {
                missingKeys.append(key)
                continue
            }
            resolvedValues[key] = value
            if meta.policy.oneTime {
                oneTimeKeys.append(key)
            }
        }

        if !expiredKeys.isEmpty {
            let joined = expiredKeys.joined(separator: ", ")
            output.writeStderr("Error: Expired key(s) purged from macOS Keychain: \(joined)")
            return 1
        }

        if !missingKeys.isEmpty {
            let joined = missingKeys.joined(separator: ", ")
            output.writeStderr("Error: Missing key(s) in macOS Keychain: \(joined)")
            return 1
        }

        // Consume one-time handoff keys before launching the child process.
        for key in oneTimeKeys {
            _ = try store.delete(name: key)
        }

        var resolvedEnv: [String: String] = [:]
        for binding in envBindings {
            if let value = resolvedValues[binding.keyName] {
                resolvedEnv[binding.envVar] = value
            }
        }

        let resolvedFDs: [FileDescriptorSecret] = fdBindings.compactMap { binding in
            guard let value = resolvedValues[binding.keyName] else { return nil }
            return FileDescriptorSecret(envVar: binding.envVar, secret: value)
        }

        let resolvedStdin = stdinKey.flatMap { resolvedValues[$0] }

        let delivery = SecretDelivery(
            environment: resolvedEnv,
            fileDescriptors: resolvedFDs,
            stdinSecret: resolvedStdin
        )

        return try executor.execute(
            command: command,
            arguments: arguments,
            delivery: delivery
        )
    }

    private func handleStatus(keyName: String) throws -> Int32 {
        guard let meta = try store.metadata(name: keyName) else {
            output.writeStderr("Key not found in macOS Keychain: \(keyName)")
            return 1
        }
        if meta.policy.isExpired(asOf: now()) {
            _ = try store.delete(name: keyName)
            output.writeStderr("Key expired and purged from macOS Keychain: \(keyName)")
            return 1
        }
        guard let secret = try store.get(name: keyName) else {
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
        if meta.policy.oneTime {
            output.writeStdout("One-Time: yes")
        }
        if let expiresAt = meta.policy.expiresAt {
            output.writeStdout("Expires: \(Self.formatDate(expiresAt))")
        }
        return 0
    }

    private func handleList() throws -> Int32 {
        let items = try store.list()
        if items.isEmpty {
            output.writeStdout("No keys stored in macOS Keychain.")
            return 0
        }

        let currentTime = now()
        for item in items {
            let modified = Self.formatDate(item.modifiedAt)
            var tags: [String] = []
            if item.policy.oneTime {
                tags.append("once")
            }
            if let expiresAt = item.policy.expiresAt {
                if item.policy.isExpired(asOf: currentTime) {
                    tags.append("expired")
                } else {
                    tags.append("expires=\(Self.formatDate(expiresAt))")
                }
            }
            if tags.isEmpty {
                output.writeStdout("\(item.name)\t\(modified)")
            } else {
                output.writeStdout("\(item.name)\t\(modified)\t[\(tags.joined(separator: ","))]")
            }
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

    private func makePolicy(ttlSeconds: Int?, oneTime: Bool) -> SecretPolicy {
        let expiresAt = ttlSeconds.map { now().addingTimeInterval(TimeInterval($0)) }
        return SecretPolicy(expiresAt: expiresAt, oneTime: oneTime)
    }

    private static func formatPolicySuffix(_ policy: SecretPolicy) -> String {
        var parts: [String] = []
        if policy.oneTime {
            parts.append("one-time")
        }
        if let expiresAt = policy.expiresAt {
            parts.append("expires \(formatDate(expiresAt))")
        }
        guard !parts.isEmpty else { return "" }
        return ", " + parts.joined(separator: ", ")
    }

    private static func formatDate(_ date: Date?) -> String {
        guard let date else { return "unknown" }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
}

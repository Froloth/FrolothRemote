import Foundation
import KcSecretCore

final class InMemorySecretStore: SecretStore {
    struct Entry {
        var secret: String
        var createdAt: Date
        var modifiedAt: Date
        var policy: SecretPolicy
        var domain: String?
        var username: String?
    }

    var entries: [String: Entry] = [:]
    var getCallCount = 0
    var listCallCount = 0
    var now: () -> Date

    init(now: @escaping () -> Date = { Date(timeIntervalSince1970: 1_764_469_617) }) {
        self.now = now
    }

    func set(name: String, secret: String, policy: SecretPolicy) throws {
        try set(name: name, secret: secret, policy: policy, domain: nil, username: nil)
    }

    func set(name: String, secret: String, policy: SecretPolicy, domain: String?, username: String?) throws {
        let timestamp = now()
        let normalizedDomain = domain.flatMap { WebDomainPolicy.normalizeDomain($0, extractFromURL: true) } ?? domain
        if var existing = entries[name] {
            existing.secret = secret
            existing.modifiedAt = timestamp
            existing.policy = policy
            if let normalizedDomain { existing.domain = normalizedDomain }
            if let username { existing.username = username }
            entries[name] = existing
        } else {
            entries[name] = Entry(
                secret: secret,
                createdAt: timestamp,
                modifiedAt: timestamp,
                policy: policy,
                domain: normalizedDomain,
                username: username
            )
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
            createdAt: entry.createdAt,
            policy: entry.policy,
            domain: entry.domain,
            username: entry.username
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
                createdAt: entry.createdAt,
                policy: entry.policy,
                domain: entry.domain,
                username: entry.username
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
    var passphraseValue: String
    var readPassphraseCallCount = 0
    var lastPrompt: String?

    init(
        isStdinTTY: Bool = false,
        passphraseValue: String = ""
    ) {
        self.isStdinTTY = isStdinTTY
        self.passphraseValue = passphraseValue
    }

    func readPassphrase(prompt: String) throws -> String {
        guard isStdinTTY else {
            throw SecretInputError.nonTTYBlocked
        }
        readPassphraseCallCount += 1
        lastPrompt = prompt
        return StandardSecretInputProvider.trimTrailingNewlines(passphraseValue)
    }
}

final class MockSecurePrompt: SecurePromptProvider {
    var responseValue: String
    var errorToThrow: Error?
    var callCount = 0
    var lastKeyName: String?
    var lastReason: String?

    init(responseValue: String = "", errorToThrow: Error? = nil) {
        self.responseValue = responseValue
        self.errorToThrow = errorToThrow
    }

    func promptSecret(keyName: String, reason: String?) throws -> String {
        callCount += 1
        lastKeyName = keyName
        lastReason = reason
        if let errorToThrow {
            throw errorToThrow
        }
        return StandardSecretInputProvider.trimTrailingNewlines(responseValue)
    }
}

final class MockProcessExecutor: ProcessExecutor {
    struct Invocation: Equatable {
        let command: String
        let arguments: [String]
        let delivery: SecretDelivery
    }

    var invocations: [Invocation] = []
    var returnCode: Int32 = 0
    var errorToThrow: Error?

    func execute(command: String, arguments: [String], delivery: SecretDelivery) throws -> Int32 {
        invocations.append(
            Invocation(command: command, arguments: arguments, delivery: delivery)
        )
        if let errorToThrow {
            throw errorToThrow
        }
        return returnCode
    }
}

final class InMemoryOwnerAuthStore: OwnerAuthStore {
    var seed: Data?

    init(seed: Data? = nil) {
        self.seed = seed
    }

    func saveTOTPSeed(_ seed: Data) throws {
        self.seed = seed
    }

    func loadTOTPSeed() throws -> Data? {
        seed
    }

    func hasTOTPSeed() throws -> Bool {
        seed != nil
    }

    @discardableResult
    func deleteTOTPSeed() throws -> Bool {
        let existed = seed != nil
        seed = nil
        return existed
    }
}

final class MockRemoteHandoffRunner: RemoteHandoffRunner {
    var simulatedSecret: String?
    var outcomeToReturn: RemoteHandoffOutcome?
    var callCount = 0

    init(simulatedSecret: String? = nil, outcomeToReturn: RemoteHandoffOutcome? = nil) {
        self.simulatedSecret = simulatedSecret
        self.outcomeToReturn = outcomeToReturn
    }

    func runSession(
        keyName: String,
        reason: String?,
        secretPolicy: SecretPolicy,
        totpSecret: Data,
        timeoutSeconds: Int,
        port: UInt16,
        publicURL: String?,
        tunnelMode: RemoteTunnelMode,
        onReady: (RemoteHandoffReadyInfo) -> Void,
        onVerifiedSecret: (String) throws -> Void
    ) throws -> RemoteHandoffOutcome {
        callCount += 1
        let base = try publicURL.map { try PublicURLValidator.validateAndNormalize($0) } ?? "http://127.0.0.1:45678"
        onReady(RemoteHandoffReadyInfo(
            keyName: keyName,
            url: "\(base)/s/mock-session-token",
            localPort: port == 0 ? 45678 : port,
            expiresAt: Date(timeIntervalSince1970: 1_800_000_000),
            tunnelMode: tunnelMode
        ))

        if let secret = simulatedSecret {
            try onVerifiedSecret(secret)
            return .completed(RemoteHandoffCompletion(
                keyName: keyName,
                maskedPreview: maskSecret(secret),
                byteCount: secret.utf8.count,
                verifiedBy: "totp",
                policy: secretPolicy
            ))
        }
        return outcomeToReturn ?? .expired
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

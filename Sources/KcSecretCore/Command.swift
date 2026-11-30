import Foundation

public struct EnvSecretBinding: Equatable, Sendable {
    public let envVar: String
    public let keyName: String

    public init(envVar: String, keyName: String) {
        self.envVar = envVar
        self.keyName = keyName
    }
}

public struct FDSecretBinding: Equatable, Sendable {
    public let envVar: String
    public let keyName: String

    public init(envVar: String, keyName: String) {
        self.envVar = envVar
        self.keyName = keyName
    }
}

public enum CLICommand: Equatable, Sendable {
    case importClipboard(keyName: String, prefix: String?, keepClipboard: Bool, ttlSeconds: Int?, oneTime: Bool)
    case set(keyName: String, useGUI: Bool, ttlSeconds: Int?, oneTime: Bool)
    case request(keyName: String, reason: String?, useGUI: Bool, ttlSeconds: Int?, oneTime: Bool)
    case run(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String]
    )
    case status(keyName: String)
    case list
    case delete(keyName: String)
    case help
}

public enum CLIParseError: Error, Equatable, CustomStringConvertible {
    case missingSubcommand
    case unknownSubcommand(String)
    case missingKeyName(subcommand: String)
    case invalidKeyName(String)
    case unexpectedArgument(String)
    case secretPassedAsArgument
    case stdinInputBlocked
    case missingOptionValue(String)
    case unknownOption(String)
    case invalidTTL(String)
    case missingSecretForEnv(String)
    case duplicateStdinSecret
    case missingKeysForRun
    case missingCommandSeparator
    case missingCommandAfterSeparator

    public var exitCode: Int32 { 2 }

    public var description: String {
        switch self {
        case .missingSubcommand:
            return "Missing subcommand. Run 'kc-secret --help' for usage."
        case let .unknownSubcommand(sub):
            return "Unknown subcommand '\(sub)'. Run 'kc-secret --help' for usage."
        case let .missingKeyName(subcommand):
            return "Missing <KEY_NAME> for '\(subcommand)'."
        case let .invalidKeyName(name):
            return "Invalid key or env name '\(name)'. Names must match ^[A-Za-z_][A-Za-z0-9_]*$."
        case let .unexpectedArgument(arg):
            return "Unexpected argument '\(arg)'."
        case .secretPassedAsArgument:
            return "Secrets cannot be passed as CLI arguments. Use an interactive TTY or '--gui'."
        case .stdinInputBlocked:
            return "Piped '--stdin' secret input is blocked to prevent agent bypass. Use an interactive TTY or '--gui'."
        case let .missingOptionValue(option):
            return "Option '\(option)' requires a value."
        case let .unknownOption(option):
            return "Unknown option '\(option)'."
        case let .invalidTTL(raw):
            return "Invalid --ttl value '\(raw)'. Expected a positive integer number of seconds."
        case let .missingSecretForEnv(envVar):
            return "Option '--env \(envVar)' requires a preceding '--secret <KEY>' or '--env <VAR>=<KEY>' syntax."
        case .duplicateStdinSecret:
            return "Only one '--stdin-secret' / '--stdin-key' may be specified per run."
        case .missingKeysForRun:
            return "At least one secret must be specified with -k/--key/--keys, --secret/--env, --fd, or --stdin-secret."
        case .missingCommandSeparator:
            return "Missing '--' separator before command."
        case .missingCommandAfterSeparator:
            return "Missing <COMMAND> after '--'."
        }
    }
}

public enum CLIParser {
    public static let usageText = """
    kc-secret - macOS Keychain secret handoff CLI (T3 secure-input pattern)

    USAGE:
      kc-secret request <KEY_NAME> [--reason <TEXT>] [--gui] [--ttl <SEC>] [--once]
      kc-secret set <KEY_NAME> [--gui] [--ttl <SEC>] [--once]
      kc-secret import-clipboard <KEY_NAME> [--prefix <PREFIX>] [--keep-clipboard] [--ttl <SEC>] [--once]
      kc-secret run [DELIVERY OPTIONS]... -- <COMMAND> [ARGS...]
      kc-secret status <KEY_NAME>
      kc-secret list
      kc-secret delete <KEY_NAME>
      kc-secret --help | -h

    SUBCOMMANDS:
      request           Prompt the human owner for a secret (interactive no-echo TTY or --gui native dialog).
      set               Store a secret from interactive no-echo TTY or --gui native dialog (non-TTY piped stdin is blocked).
      import-clipboard  Read secret from macOS clipboard, store in Keychain, and clear clipboard.
      run               Inject Keychain secrets via env/FD/stdin into a child process with real-time [REDACTED] output filtering.
      status            Show masked preview, byte length, policy, and modification timestamp for a key.
      list              List stored key names and metadata (never reads secret data).
      delete            Delete a stored key from macOS Keychain.

    RUN DELIVERY OPTIONS:
      -k, --key <KEY>              Inject Keychain <KEY> as env var <KEY>.
      --keys <K1,K2>               Inject multiple comma-separated Keychain keys as env vars.
      --secret <KEY> [--env <VAR>] Inject Keychain <KEY> as env var <VAR> (defaults to <KEY>).
      --env <VAR>=<KEY>            Inject Keychain <KEY> as env var <VAR>.
      --fd <KEY>                   Inject <KEY> via an anonymous read-only pipe FD (env var KC_SECRET_FD_<KEY>).
      --fd <VAR>=<KEY>             Inject <KEY> via an anonymous read-only pipe FD (env var <VAR>).
      --stdin-secret <KEY>         Write <KEY> to the child process stdin pipe (alias: --stdin-key).

    KEY & ENV NAMES:
      Must match ^[A-Za-z_][A-Za-z0-9_]*$ (exit code 2 if invalid).
    """

    /// Parses command-line arguments (excluding `argv[0]`).
    public static func parse(_ args: [String]) throws -> CLICommand {
        guard let subcommand = args.first else {
            throw CLIParseError.missingSubcommand
        }

        let rest = Array(args.dropFirst())

        switch subcommand {
        case "--help", "-h", "help":
            return .help
        case "import-clipboard":
            return try parseImportClipboard(rest)
        case "set":
            return try parseSet(rest)
        case "request":
            return try parseRequest(rest)
        case "run":
            return try parseRun(rest)
        case "status":
            return try parseSingleKeyCommand(rest, subcommand: "status").map { .status(keyName: $0) } ?? .help
        case "list":
            return try parseList(rest)
        case "delete":
            return try parseSingleKeyCommand(rest, subcommand: "delete").map { .delete(keyName: $0) } ?? .help
        default:
            throw CLIParseError.unknownSubcommand(subcommand)
        }
    }

    private static func parseImportClipboard(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var prefix: String?
        var keepClipboard = false
        var ttlSeconds: Int?
        var oneTime = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--keep-clipboard":
                keepClipboard = true
                index += 1
            case "--once":
                oneTime = true
                index += 1
            case "--prefix":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--prefix")
                }
                prefix = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--ttl")
                }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--prefix=") {
                    prefix = String(arg.dropFirst("--prefix=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                    index += 1
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "import-clipboard")
        }
        try validateKey(resolvedKey)
        return .importClipboard(
            keyName: resolvedKey,
            prefix: prefix,
            keepClipboard: keepClipboard,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime
        )
    }

    private static func parseSet(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var useGUI = false
        var ttlSeconds: Int?
        var oneTime = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--stdin":
                throw CLIParseError.stdinInputBlocked
            case "--gui":
                useGUI = true
                index += 1
            case "--once":
                oneTime = true
                index += 1
            case "--ttl":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--ttl")
                }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                    index += 1
                } else {
                    throw CLIParseError.secretPassedAsArgument
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "set")
        }
        try validateKey(resolvedKey)
        return .set(keyName: resolvedKey, useGUI: useGUI, ttlSeconds: ttlSeconds, oneTime: oneTime)
    }

    private static func parseRequest(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var reason: String?
        var useGUI = false
        var ttlSeconds: Int?
        var oneTime = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--stdin":
                throw CLIParseError.stdinInputBlocked
            case "--gui":
                useGUI = true
                index += 1
            case "--once":
                oneTime = true
                index += 1
            case "--reason":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--reason")
                }
                reason = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--ttl")
                }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                    index += 1
                } else {
                    throw CLIParseError.secretPassedAsArgument
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "request")
        }
        try validateKey(resolvedKey)
        return .request(
            keyName: resolvedKey,
            reason: reason,
            useGUI: useGUI,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime
        )
    }

    private static func parseRun(_ args: [String]) throws -> CLICommand {
        guard let separatorIndex = args.firstIndex(of: "--") else {
            if args.contains("--help") || args.contains("-h") {
                return .help
            }
            throw CLIParseError.missingCommandSeparator
        }

        let optionArgs = Array(args[..<separatorIndex])
        let commandArgs = Array(args[(separatorIndex + 1)...])

        var envBindings: [EnvSecretBinding] = []
        var seenEnvVars = Set<String>()
        var fdBindings: [FDSecretBinding] = []
        var seenFDEnvVars = Set<String>()
        var stdinKey: String?
        var pendingSecretKey: String?

        func appendEnvBinding(envVar: String, keyName: String) throws {
            try validateKey(envVar)
            try validateKey(keyName)
            if seenEnvVars.insert(envVar).inserted {
                envBindings.append(EnvSecretBinding(envVar: envVar, keyName: keyName))
            } else if let idx = envBindings.firstIndex(where: { $0.envVar == envVar }) {
                envBindings[idx] = EnvSecretBinding(envVar: envVar, keyName: keyName)
            }
        }

        func flushPendingSecret() throws {
            if let key = pendingSecretKey {
                try appendEnvBinding(envVar: key, keyName: key)
                pendingSecretKey = nil
            }
        }

        func appendFDBinding(_ spec: String) throws {
            let envVar: String
            let keyName: String
            if let eqIdx = spec.firstIndex(of: "=") {
                envVar = String(spec[..<eqIdx])
                keyName = String(spec[spec.index(after: eqIdx)...])
            } else {
                keyName = spec
                envVar = "KC_SECRET_FD_\(spec)"
            }
            try validateKey(envVar)
            try validateKey(keyName)
            if seenFDEnvVars.insert(envVar).inserted {
                fdBindings.append(FDSecretBinding(envVar: envVar, keyName: keyName))
            } else if let idx = fdBindings.firstIndex(where: { $0.envVar == envVar }) {
                fdBindings[idx] = FDSecretBinding(envVar: envVar, keyName: keyName)
            }
        }

        func parseEnvSpec(_ spec: String) throws {
            if let eqIdx = spec.firstIndex(of: "=") {
                try flushPendingSecret()
                let envVar = String(spec[..<eqIdx])
                let keyName = String(spec[spec.index(after: eqIdx)...])
                try appendEnvBinding(envVar: envVar, keyName: keyName)
            } else if let key = pendingSecretKey {
                try appendEnvBinding(envVar: spec, keyName: key)
                pendingSecretKey = nil
            } else {
                throw CLIParseError.missingSecretForEnv(spec)
            }
        }

        func setStdinSecret(_ rawKey: String) throws {
            try flushPendingSecret()
            guard stdinKey == nil else {
                throw CLIParseError.duplicateStdinSecret
            }
            try validateKey(rawKey)
            stdinKey = rawKey
        }

        var index = 0
        while index < optionArgs.count {
            let arg = optionArgs[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "-k", "--key":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                let key = optionArgs[index + 1]
                try appendEnvBinding(envVar: key, keyName: key)
                index += 2
            case "--keys":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                let splitKeys = optionArgs[index + 1].split(
                    separator: ",",
                    omittingEmptySubsequences: false
                ).map(String.init)
                for key in splitKeys {
                    try appendEnvBinding(envVar: key, keyName: key)
                }
                index += 2
            case "--secret":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                let key = optionArgs[index + 1]
                try validateKey(key)
                pendingSecretKey = key
                index += 2
            case "--env":
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                try parseEnvSpec(optionArgs[index + 1])
                index += 2
            case "--fd":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                try appendFDBinding(optionArgs[index + 1])
                index += 2
            case "--stdin-secret", "--stdin-key":
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                try setStdinSecret(optionArgs[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--key=") {
                    try flushPendingSecret()
                    let key = String(arg.dropFirst("--key=".count))
                    try appendEnvBinding(envVar: key, keyName: key)
                    index += 1
                } else if arg.hasPrefix("--keys=") {
                    try flushPendingSecret()
                    let raw = String(arg.dropFirst("--keys=".count))
                    let splitKeys = raw.split(
                        separator: ",",
                        omittingEmptySubsequences: false
                    ).map(String.init)
                    for key in splitKeys {
                        try appendEnvBinding(envVar: key, keyName: key)
                    }
                    index += 1
                } else if arg.hasPrefix("--secret=") {
                    try flushPendingSecret()
                    let key = String(arg.dropFirst("--secret=".count))
                    try validateKey(key)
                    pendingSecretKey = key
                    index += 1
                } else if arg.hasPrefix("--env=") {
                    try parseEnvSpec(String(arg.dropFirst("--env=".count)))
                    index += 1
                } else if arg.hasPrefix("--fd=") {
                    try flushPendingSecret()
                    try appendFDBinding(String(arg.dropFirst("--fd=".count)))
                    index += 1
                } else if arg.hasPrefix("--stdin-secret=") {
                    try setStdinSecret(String(arg.dropFirst("--stdin-secret=".count)))
                    index += 1
                } else if arg.hasPrefix("--stdin-key=") {
                    try setStdinSecret(String(arg.dropFirst("--stdin-key=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        try flushPendingSecret()

        guard !envBindings.isEmpty || !fdBindings.isEmpty || stdinKey != nil else {
            throw CLIParseError.missingKeysForRun
        }
        guard let command = commandArgs.first, !command.isEmpty else {
            throw CLIParseError.missingCommandAfterSeparator
        }
        let forwardedArgs = Array(commandArgs.dropFirst())
        return .run(
            envBindings: envBindings,
            fdBindings: fdBindings,
            stdinKey: stdinKey,
            command: command,
            arguments: forwardedArgs
        )
    }

    private static func parseSingleKeyCommand(_ args: [String], subcommand: String) throws -> String? {
        var keyName: String?
        for arg in args {
            switch arg {
            case "--help", "-h":
                return nil
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: subcommand)
        }
        try validateKey(resolvedKey)
        return resolvedKey
    }

    private static func parseList(_ args: [String]) throws -> CLICommand {
        for arg in args {
            if arg == "--help" || arg == "-h" {
                return .help
            }
            if arg.hasPrefix("-") {
                throw CLIParseError.unknownOption(arg)
            }
            throw CLIParseError.unexpectedArgument(arg)
        }
        return .list
    }

    private static func parsePositiveInt(_ raw: String) throws -> Int {
        guard let value = Int(raw), value > 0 else {
            throw CLIParseError.invalidTTL(raw)
        }
        return value
    }

    private static func validateKey(_ name: String) throws {
        guard KeyNameValidator.isValid(name) else {
            throw CLIParseError.invalidKeyName(name)
        }
    }
}

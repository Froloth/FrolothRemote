import Foundation

public enum CLICommand: Equatable, Sendable {
    case importClipboard(keyName: String, prefix: String?, keepClipboard: Bool)
    case set(keyName: String, fromStdin: Bool)
    case run(keys: [String], command: String, arguments: [String])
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
    case missingOptionValue(String)
    case unknownOption(String)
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
            return "Invalid key name '\(name)'. Key names must match ^[A-Za-z_][A-Za-z0-9_]*$."
        case let .unexpectedArgument(arg):
            return "Unexpected argument '\(arg)'."
        case .secretPassedAsArgument:
            return "Secrets cannot be passed as CLI arguments. Use interactive prompt or '--stdin'."
        case let .missingOptionValue(option):
            return "Option '\(option)' requires a value."
        case let .unknownOption(option):
            return "Unknown option '\(option)'."
        case .missingKeysForRun:
            return "At least one key must be specified with -k, --key, or --keys."
        case .missingCommandSeparator:
            return "Missing '--' separator before command."
        case .missingCommandAfterSeparator:
            return "Missing <COMMAND> after '--'."
        }
    }
}

public enum CLIParser {
    public static let usageText = """
    kc-secret - macOS Keychain secret bridge CLI

    USAGE:
      kc-secret import-clipboard <KEY_NAME> [--prefix <PREFIX>] [--keep-clipboard]
      kc-secret set <KEY_NAME> [--stdin]
      kc-secret run (-k <KEY> | --key <KEY> | --keys <K1,K2>)... -- <COMMAND> [ARGS...]
      kc-secret status <KEY_NAME>
      kc-secret list
      kc-secret delete <KEY_NAME>
      kc-secret --help | -h

    SUBCOMMANDS:
      import-clipboard  Read secret from macOS clipboard, store in Keychain, and clear clipboard.
      set               Store secret from interactive no-echo prompt or stdin (never CLI args).
      run               Inject Keychain secrets into child process environment and exec command.
      status            Show masked preview, byte length, and modification timestamp for a key.
      list              List stored key names and modification timestamps (never reads secret data).
      delete            Delete a stored key from macOS Keychain.

    KEY NAMES:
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

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--keep-clipboard":
                keepClipboard = true
                index += 1
            case "--prefix":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--prefix")
                }
                prefix = args[index + 1]
                index += 2
            default:
                if arg.hasPrefix("--prefix=") {
                    prefix = String(arg.dropFirst("--prefix=".count))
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
        return .importClipboard(keyName: resolvedKey, prefix: prefix, keepClipboard: keepClipboard)
    }

    private static func parseSet(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var fromStdin = false

        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--stdin":
                fromStdin = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                } else {
                    throw CLIParseError.secretPassedAsArgument
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "set")
        }
        try validateKey(resolvedKey)
        return .set(keyName: resolvedKey, fromStdin: fromStdin)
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

        var keys: [String] = []
        var seen = Set<String>()

        func appendKey(_ rawKey: String) throws {
            try validateKey(rawKey)
            if seen.insert(rawKey).inserted {
                keys.append(rawKey)
            }
        }

        var index = 0
        while index < optionArgs.count {
            let arg = optionArgs[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "-k", "--key":
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                try appendKey(optionArgs[index + 1])
                index += 2
            case "--keys":
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                let splitKeys = optionArgs[index + 1].split(
                    separator: ",",
                    omittingEmptySubsequences: false
                ).map(String.init)
                for key in splitKeys {
                    try appendKey(key)
                }
                index += 2
            default:
                if arg.hasPrefix("--key=") {
                    try appendKey(String(arg.dropFirst("--key=".count)))
                    index += 1
                } else if arg.hasPrefix("--keys=") {
                    let raw = String(arg.dropFirst("--keys=".count))
                    let splitKeys = raw.split(
                        separator: ",",
                        omittingEmptySubsequences: false
                    ).map(String.init)
                    for key in splitKeys {
                        try appendKey(key)
                    }
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard !keys.isEmpty else {
            throw CLIParseError.missingKeysForRun
        }
        guard let command = commandArgs.first, !command.isEmpty else {
            throw CLIParseError.missingCommandAfterSeparator
        }
        let forwardedArgs = Array(commandArgs.dropFirst())
        return .run(keys: keys, command: command, arguments: forwardedArgs)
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

    private static func validateKey(_ name: String) throws {
        guard KeyNameValidator.isValid(name) else {
            throw CLIParseError.invalidKeyName(name)
        }
    }
}

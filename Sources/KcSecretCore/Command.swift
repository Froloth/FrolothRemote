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

public enum AuthAction: Equatable, Sendable {
    case initTOTP(label: String?, force: Bool)
    case status
    case reset
}

public struct WebFormField: Equatable, Sendable {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

public struct WebFormFileField: Equatable, Sendable {
    public let name: String
    public let filePath: String

    public init(name: String, filePath: String) {
        self.name = name
        self.filePath = filePath
    }
}

public struct WebLoginCommand: Equatable, Sendable {
    public let domain: String
    public let keyName: String
    public let loginURL: String
    public let userField: String
    public let passField: String
    public let username: String?
    public let extraFields: [WebFormField]
    public let sessionKey: String
    public let sessionTTLSeconds: Int?
    public let reason: String?
    public let preferRemote: Bool
    public let allowInsecureLoopback: Bool
    public let dryRun: Bool
    public let jsonOutput: Bool

    public init(
        domain: String,
        keyName: String,
        loginURL: String,
        userField: String = "username",
        passField: String = "password",
        username: String? = nil,
        extraFields: [WebFormField] = [],
        sessionKey: String,
        sessionTTLSeconds: Int? = nil,
        reason: String? = nil,
        preferRemote: Bool = false,
        allowInsecureLoopback: Bool = false,
        dryRun: Bool = false,
        jsonOutput: Bool = false
    ) {
        self.domain = domain
        self.keyName = keyName
        self.loginURL = loginURL
        self.userField = userField
        self.passField = passField
        self.username = username
        self.extraFields = extraFields
        self.sessionKey = sessionKey
        self.sessionTTLSeconds = sessionTTLSeconds
        self.reason = reason
        self.preferRemote = preferRemote
        self.allowInsecureLoopback = allowInsecureLoopback
        self.dryRun = dryRun
        self.jsonOutput = jsonOutput
    }
}

public struct WebRequestCommand: Equatable, Sendable {
    public let sessionKey: String
    public let domain: String
    public let method: String
    public let url: String
    public let formFields: [WebFormField]
    public let formFileFields: [WebFormFileField]
    public let headers: [WebFormField]
    public let rawBody: String?
    public let rawBodyFile: String?
    public let reason: String?
    public let preferRemote: Bool
    public let allowInsecureLoopback: Bool
    public let dryRun: Bool
    public let jsonOutput: Bool

    public init(
        sessionKey: String,
        domain: String,
        method: String = "GET",
        url: String,
        formFields: [WebFormField] = [],
        formFileFields: [WebFormFileField] = [],
        headers: [WebFormField] = [],
        rawBody: String? = nil,
        rawBodyFile: String? = nil,
        reason: String? = nil,
        preferRemote: Bool = false,
        allowInsecureLoopback: Bool = false,
        dryRun: Bool = false,
        jsonOutput: Bool = false
    ) {
        self.sessionKey = sessionKey
        self.domain = domain
        self.method = method
        self.url = url
        self.formFields = formFields
        self.formFileFields = formFileFields
        self.headers = headers
        self.rawBody = rawBody
        self.rawBodyFile = rawBodyFile
        self.reason = reason
        self.preferRemote = preferRemote
        self.allowInsecureLoopback = allowInsecureLoopback
        self.dryRun = dryRun
        self.jsonOutput = jsonOutput
    }
}

public enum CLICommand: Equatable, Sendable {
    case importClipboard(
        keyName: String,
        prefix: String?,
        keepClipboard: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case set(
        keyName: String,
        useGUI: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case request(
        keyName: String,
        reason: String?,
        useGUI: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case requestRemote(
        keyName: String,
        reason: String?,
        ttlSeconds: Int?,
        oneTime: Bool,
        jsonOutput: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case remoteRequest(
        keyName: String,
        reason: String?,
        ttlSeconds: Int?,
        oneTime: Bool,
        timeoutSeconds: Int,
        port: UInt16,
        publicURL: String?,
        tunnelMode: RemoteTunnelMode,
        jsonOutput: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case auth(AuthAction)
    case run(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String]
    )
    case runRemote(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String],
        jsonOutput: Bool
    )
    case webLogin(WebLoginCommand)
    case webRequest(WebRequestCommand)
    case status(keyName: String)
    case statusJSON(keyName: String)
    case list
    case listJSON
    case delete(keyName: String)
    case doctor(jsonOutput: Bool)
    case migrate(deleteLegacy: Bool, jsonOutput: Bool)
    case agentGuide(jsonOutput: Bool)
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
    case invalidTimeout(String)
    case invalidPort(String)
    case invalidTunnelMode(String)
    case missingSecretForEnv(String)
    case duplicateStdinSecret
    case missingKeysForRun
    case missingCommandSeparator
    case missingCommandAfterSeparator
    case missingRequiredOption(String, subcommand: String)
    case invalidDomain(String)
    case invalidHTTPMethod(String)
    case invalidKeyValuePair(option: String, value: String)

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
        case let .invalidTimeout(raw):
            return "Invalid --timeout value '\(raw)'. Expected a positive integer number of seconds."
        case let .invalidPort(raw):
            return "Invalid --port value '\(raw)'. Expected an integer between 0 and 65535."
        case let .invalidTunnelMode(raw):
            return "Invalid --tunnel value '\(raw)'. Expected one of: none, cloudflared, tailscale."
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
        case let .missingRequiredOption(option, subcommand):
            return "Missing required option '\(option)' for '\(subcommand)'."
        case let .invalidDomain(raw):
            return "Invalid --domain value '\(raw)'. Expected a bare hostname such as 'news.hada.io'."
        case let .invalidHTTPMethod(raw):
            return "Invalid --method value '\(raw)'. Expected one of: GET, POST, PUT, PATCH, DELETE, HEAD."
        case let .invalidKeyValuePair(option, value):
            return "Invalid '\(option)' value '\(value)'. Expected 'KEY=VALUE' format."
        }
    }
}

public enum CLIParser {
    public static let usageText = """
    kc-secret - macOS Keychain secret handoff CLI (local & remote out-of-band)

    USAGE:
      kc-secret auth init [--label <LABEL>] [--force]
      kc-secret auth status
      kc-secret auth reset
      kc-secret request <KEY_NAME> [--reason <TEXT>] [--gui] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once]
      kc-secret remote-request <KEY_NAME> [--reason <TEXT>] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once] [--timeout <SEC>] [--port <PORT>] [--public-url <HTTPS_URL>] [--tunnel none|cloudflared|tailscale] [--json]
      kc-secret set <KEY_NAME> [--gui] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once]
      kc-secret import-clipboard <KEY_NAME> [--prefix <PREFIX>] [--keep-clipboard] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once]
      kc-secret run [DELIVERY OPTIONS]... -- <COMMAND> [ARGS...]
      kc-secret web-login --domain <HOST> --key <KEY> --login-url <URL> --session <SESSION_KEY> [--user-field <F>] [--pass-field <F>] [--username <U>] [--extra <K=V>]... [--ttl <SEC>] [--remote] [--reason <TEXT>] [--dry-run] [--json]
      kc-secret web-request --session <SESSION_KEY> --domain <HOST> --url <URL> [--method <METHOD>] [--form <K=V>]... [--form-file <K=PATH>]... [--header <K:V>]... [--remote] [--reason <TEXT>] [--dry-run] [--json]
      kc-secret status <KEY_NAME> [--json]
      kc-secret list [--json]
      kc-secret delete <KEY_NAME>
      kc-secret doctor [--json]
      kc-secret migrate [--delete-legacy] [--json]
      kc-secret agent-guide [--json]
      kc-secret --help | -h

    SUBCOMMANDS:
      auth              [Deprecated in v2] Configure or inspect legacy TOTP verification (TTY-only init).
      request           Prompt the human owner locally (interactive no-echo TTY or --gui native dialog).
      remote-request    Start a loopback one-time verified web handoff for remote/mobile browsers.
      set               Store a secret from interactive no-echo TTY or --gui native dialog (non-TTY piped stdin is blocked).
      import-clipboard  Read secret from macOS clipboard, store in Keychain/Vault, and clear clipboard.
      run               Inject secrets via env/FD/stdin into a child process with real-time [REDACTED] output filtering.
      web-login         Perform domain-bound HTTPS login in memory and store encrypted session cookies in the Vault.
      web-request       Send an authenticated HTTPS request to a bound domain using an encrypted Vault session.
      status            Show masked preview, byte length, policy, and modification timestamp for a key.
      list              List stored key names and metadata (never reads secret data).
      delete            Delete a stored key.
      doctor            Check Vault/Keychain health, Touch ID/system auth, v0.1 migration status, and remote unlock readiness.
      migrate           Migrate v0.1 legacy Keychain items into the v2 encrypted Vault.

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
        case "auth":
            return try parseAuth(rest)
        case "import-clipboard":
            return try parseImportClipboard(rest)
        case "set":
            return try parseSet(rest)
        case "request":
            return try parseRequest(rest)
        case "remote-request":
            return try parseRemoteRequest(rest)
        case "run":
            return try parseRun(rest)
        case "web-login":
            return try parseWebLogin(rest)
        case "web-request":
            return try parseWebRequest(rest)
        case "status":
            return try parseStatus(rest)
        case "list":
            return try parseList(rest)
        case "delete":
            return try parseSingleKeyCommand(rest, subcommand: "delete").map { .delete(keyName: $0) } ?? .help
        case "doctor":
            return try parseDoctor(rest)
        case "migrate":
            return try parseMigrate(rest)
        case "agent-guide":
            return try parseAgentGuide(rest)
        default:
            throw CLIParseError.unknownSubcommand(subcommand)
        }
    }

    private static func parseAuth(_ args: [String]) throws -> CLICommand {
        guard let action = args.first else {
            throw CLIParseError.missingSubcommand
        }
        let rest = Array(args.dropFirst())
        switch action {
        case "--help", "-h":
            return .help
        case "status":
            for arg in rest {
                if arg == "--help" || arg == "-h" { return .help }
                if arg.hasPrefix("-") { throw CLIParseError.unknownOption(arg) }
                throw CLIParseError.unexpectedArgument(arg)
            }
            return .auth(.status)
        case "reset":
            for arg in rest {
                if arg == "--help" || arg == "-h" { return .help }
                if arg.hasPrefix("-") { throw CLIParseError.unknownOption(arg) }
                throw CLIParseError.unexpectedArgument(arg)
            }
            return .auth(.reset)
        case "init":
            var label: String?
            var force = false
            var index = 0
            while index < rest.count {
                let arg = rest[index]
                switch arg {
                case "--help", "-h":
                    return .help
                case "--force":
                    force = true
                    index += 1
                case "--label":
                    guard index + 1 < rest.count else {
                        throw CLIParseError.missingOptionValue("--label")
                    }
                    label = rest[index + 1]
                    index += 2
                default:
                    if arg.hasPrefix("--label=") {
                        label = String(arg.dropFirst("--label=".count))
                        index += 1
                    } else if arg.hasPrefix("-") {
                        throw CLIParseError.unknownOption(arg)
                    } else {
                        throw CLIParseError.unexpectedArgument(arg)
                    }
                }
            }
            return .auth(.initTOTP(label: label, force: force))
        default:
            throw CLIParseError.unknownSubcommand("auth \(action)")
        }
    }

    private static func parseRemoteRequest(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var reason: String?
        var domain: String?
        var username: String?
        var ttlSeconds: Int?
        var oneTime = false
        var timeoutSeconds = 300
        var port: UInt16 = 0
        var publicURL: String?
        var tunnelMode: RemoteTunnelMode = .none
        var jsonOutput = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--once":
                oneTime = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "--reason":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--reason") }
                reason = args[index + 1]
                index += 2
            case "--domain":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--domain") }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--username") }
                username = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--ttl") }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            case "--timeout":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--timeout") }
                timeoutSeconds = try parsePositiveTimeout(args[index + 1])
                index += 2
            case "--port":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--port") }
                port = try parsePort(args[index + 1])
                index += 2
            case "--public-url":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--public-url") }
                publicURL = args[index + 1]
                index += 2
            case "--tunnel":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--tunnel") }
                tunnelMode = try parseTunnelMode(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("--timeout=") {
                    timeoutSeconds = try parsePositiveTimeout(String(arg.dropFirst("--timeout=".count)))
                    index += 1
                } else if arg.hasPrefix("--port=") {
                    port = try parsePort(String(arg.dropFirst("--port=".count)))
                    index += 1
                } else if arg.hasPrefix("--public-url=") {
                    publicURL = String(arg.dropFirst("--public-url=".count))
                    index += 1
                } else if arg.hasPrefix("--tunnel=") {
                    tunnelMode = try parseTunnelMode(String(arg.dropFirst("--tunnel=".count)))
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
            throw CLIParseError.missingKeyName(subcommand: "remote-request")
        }
        try validateKey(resolvedKey)
        return .remoteRequest(
            keyName: resolvedKey,
            reason: reason,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime,
            timeoutSeconds: timeoutSeconds,
            port: port,
            publicURL: publicURL,
            tunnelMode: tunnelMode,
            jsonOutput: jsonOutput,
            domain: domain,
            username: username
        )
    }

    private static func parseImportClipboard(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var prefix: String?
        var domain: String?
        var username: String?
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
            case "--domain":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--domain")
                }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--username")
                }
                username = args[index + 1]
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
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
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
            oneTime: oneTime,
            domain: domain,
            username: username
        )
    }

    private static func parseSet(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var useGUI = false
        var domain: String?
        var username: String?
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
            case "--domain":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--domain")
                }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--username")
                }
                username = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--ttl")
                }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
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
            throw CLIParseError.missingKeyName(subcommand: "set")
        }
        try validateKey(resolvedKey)
        return .set(
            keyName: resolvedKey,
            useGUI: useGUI,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime,
            domain: domain,
            username: username
        )
    }

    private static func parseRequest(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var reason: String?
        var domain: String?
        var username: String?
        var useGUI = false
        var useRemote = false
        var jsonOutput = false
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
            case "--remote":
                useRemote = true
                index += 1
            case "--json":
                jsonOutput = true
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
            case "--domain":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--domain")
                }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--username")
                }
                username = args[index + 1]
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
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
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
        if useRemote {
            return .requestRemote(
                keyName: resolvedKey,
                reason: reason,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime,
                jsonOutput: jsonOutput,
                domain: domain,
                username: username
            )
        }
        return .request(
            keyName: resolvedKey,
            reason: reason,
            useGUI: useGUI,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime,
            domain: domain,
            username: username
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
        var useRemote = false
        var jsonOutput = false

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
            case "--remote":
                useRemote = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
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
        if useRemote {
            return .runRemote(
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: command,
                arguments: forwardedArgs,
                jsonOutput: jsonOutput
            )
        }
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

    private static func parseStatus(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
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
            throw CLIParseError.missingKeyName(subcommand: "status")
        }
        try validateKey(resolvedKey)
        return jsonOutput ? .statusJSON(keyName: resolvedKey) : .status(keyName: resolvedKey)
    }

    private static func parseList(_ args: [String]) throws -> CLICommand {
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return jsonOutput ? .listJSON : .list
    }

    private static func parseDoctor(_ args: [String]) throws -> CLICommand {
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return .doctor(jsonOutput: jsonOutput)
    }

    private static func parseMigrate(_ args: [String]) throws -> CLICommand {
        var deleteLegacy = false
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--delete-legacy":
                deleteLegacy = true
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return .migrate(deleteLegacy: deleteLegacy, jsonOutput: jsonOutput)
    }

    private static func parseAgentGuide(_ args: [String]) throws -> CLICommand {
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return .agentGuide(jsonOutput: jsonOutput)
    }

    private static func parseWebLogin(_ args: [String]) throws -> CLICommand {
        var domain: String?
        var keyName: String?
        var loginURL: String?
        var userField = "username"
        var passField = "password"
        var username: String?
        var extraFields: [WebFormField] = []
        var sessionKey: String?
        var sessionTTLSeconds: Int?
        var reason: String?
        var preferRemote = false
        var allowInsecureLoopback = false
        var dryRun = false
        var jsonOutput = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--remote":
                preferRemote = true
                index += 1
            case "--allow-insecure-loopback":
                allowInsecureLoopback = true
                index += 1
            case "--dry-run":
                dryRun = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "--domain":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--domain") }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "-k", "--key":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                keyName = args[index + 1]
                index += 2
            case "--login-url":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--login-url") }
                loginURL = args[index + 1]
                index += 2
            case "--user-field":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--user-field") }
                userField = args[index + 1]
                index += 2
            case "--pass-field":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--pass-field") }
                passField = args[index + 1]
                index += 2
            case "--username":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--username") }
                username = args[index + 1]
                index += 2
            case "--extra":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--extra") }
                extraFields.append(try parseKeyValue(args[index + 1], option: "--extra"))
                index += 2
            case "--session":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--session") }
                sessionKey = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--ttl") }
                sessionTTLSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            case "--reason":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--reason") }
                reason = args[index + 1]
                index += 2
            default:
                if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--key=") {
                    keyName = String(arg.dropFirst("--key=".count))
                    index += 1
                } else if arg.hasPrefix("--login-url=") {
                    loginURL = String(arg.dropFirst("--login-url=".count))
                    index += 1
                } else if arg.hasPrefix("--user-field=") {
                    userField = String(arg.dropFirst("--user-field=".count))
                    index += 1
                } else if arg.hasPrefix("--pass-field=") {
                    passField = String(arg.dropFirst("--pass-field=".count))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
                    index += 1
                } else if arg.hasPrefix("--extra=") {
                    extraFields.append(try parseKeyValue(String(arg.dropFirst("--extra=".count)), option: "--extra"))
                    index += 1
                } else if arg.hasPrefix("--session=") {
                    sessionKey = String(arg.dropFirst("--session=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    sessionTTLSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedDomain = domain else {
            throw CLIParseError.missingRequiredOption("--domain", subcommand: "web-login")
        }
        guard let resolvedKey = keyName else {
            throw CLIParseError.missingRequiredOption("--key", subcommand: "web-login")
        }
        guard let resolvedURL = loginURL else {
            throw CLIParseError.missingRequiredOption("--login-url", subcommand: "web-login")
        }
        guard let resolvedSession = sessionKey else {
            throw CLIParseError.missingRequiredOption("--session", subcommand: "web-login")
        }
        try validateKey(resolvedKey)
        try validateKey(resolvedSession)

        return .webLogin(WebLoginCommand(
            domain: resolvedDomain,
            keyName: resolvedKey,
            loginURL: resolvedURL,
            userField: userField,
            passField: passField,
            username: username,
            extraFields: extraFields,
            sessionKey: resolvedSession,
            sessionTTLSeconds: sessionTTLSeconds,
            reason: reason,
            preferRemote: preferRemote,
            allowInsecureLoopback: allowInsecureLoopback,
            dryRun: dryRun,
            jsonOutput: jsonOutput
        ))
    }

    private static func parseWebRequest(_ args: [String]) throws -> CLICommand {
        var sessionKey: String?
        var domain: String?
        var method = "GET"
        var url: String?
        var formFields: [WebFormField] = []
        var formFileFields: [WebFormFileField] = []
        var headers: [WebFormField] = []
        var rawBody: String?
        var rawBodyFile: String?
        var reason: String?
        var preferRemote = false
        var allowInsecureLoopback = false
        var dryRun = false
        var jsonOutput = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--remote":
                preferRemote = true
                index += 1
            case "--allow-insecure-loopback":
                allowInsecureLoopback = true
                index += 1
            case "--dry-run":
                dryRun = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "--session":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--session") }
                sessionKey = args[index + 1]
                index += 2
            case "--domain":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--domain") }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--method", "-X":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                method = try parseHTTPMethod(args[index + 1])
                index += 2
            case "--url":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--url") }
                url = args[index + 1]
                index += 2
            case "--form":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--form") }
                formFields.append(try parseKeyValue(args[index + 1], option: "--form"))
                index += 2
            case "--form-file":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--form-file") }
                let pair = try parseKeyValue(args[index + 1], option: "--form-file")
                formFileFields.append(WebFormFileField(name: pair.name, filePath: pair.value))
                index += 2
            case "--header", "-H":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                headers.append(try parseHeader(args[index + 1], option: arg))
                index += 2
            case "--body":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--body") }
                rawBody = args[index + 1]
                index += 2
            case "--body-file":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--body-file") }
                rawBodyFile = args[index + 1]
                index += 2
            case "--reason":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--reason") }
                reason = args[index + 1]
                index += 2
            default:
                if arg.hasPrefix("--session=") {
                    sessionKey = String(arg.dropFirst("--session=".count))
                    index += 1
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--method=") {
                    method = try parseHTTPMethod(String(arg.dropFirst("--method=".count)))
                    index += 1
                } else if arg.hasPrefix("--url=") {
                    url = String(arg.dropFirst("--url=".count))
                    index += 1
                } else if arg.hasPrefix("--form=") {
                    formFields.append(try parseKeyValue(String(arg.dropFirst("--form=".count)), option: "--form"))
                    index += 1
                } else if arg.hasPrefix("--form-file=") {
                    let pair = try parseKeyValue(String(arg.dropFirst("--form-file=".count)), option: "--form-file")
                    formFileFields.append(WebFormFileField(name: pair.name, filePath: pair.value))
                    index += 1
                } else if arg.hasPrefix("--header=") {
                    headers.append(try parseHeader(String(arg.dropFirst("--header=".count)), option: "--header"))
                    index += 1
                } else if arg.hasPrefix("--body=") {
                    rawBody = String(arg.dropFirst("--body=".count))
                    index += 1
                } else if arg.hasPrefix("--body-file=") {
                    rawBodyFile = String(arg.dropFirst("--body-file=".count))
                    index += 1
                } else if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedSession = sessionKey else {
            throw CLIParseError.missingRequiredOption("--session", subcommand: "web-request")
        }
        guard let resolvedDomain = domain else {
            throw CLIParseError.missingRequiredOption("--domain", subcommand: "web-request")
        }
        guard let resolvedURL = url else {
            throw CLIParseError.missingRequiredOption("--url", subcommand: "web-request")
        }
        try validateKey(resolvedSession)

        return .webRequest(WebRequestCommand(
            sessionKey: resolvedSession,
            domain: resolvedDomain,
            method: method,
            url: resolvedURL,
            formFields: formFields,
            formFileFields: formFileFields,
            headers: headers,
            rawBody: rawBody,
            rawBodyFile: rawBodyFile,
            reason: reason,
            preferRemote: preferRemote,
            allowInsecureLoopback: allowInsecureLoopback,
            dryRun: dryRun,
            jsonOutput: jsonOutput
        ))
    }

    private static func parseDomain(_ raw: String) throws -> String {
        guard let normalized = WebDomainPolicy.normalizeDomain(raw) else {
            throw CLIParseError.invalidDomain(raw)
        }
        return normalized
    }

    private static func parseHTTPMethod(_ raw: String) throws -> String {
        let upper = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let allowed: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
        guard allowed.contains(upper) else {
            throw CLIParseError.invalidHTTPMethod(raw)
        }
        return upper
    }

    private static func parseKeyValue(_ raw: String, option: String) throws -> WebFormField {
        guard let eqIdx = raw.firstIndex(of: "=") else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        let name = String(raw[..<eqIdx])
        let value = String(raw[raw.index(after: eqIdx)...])
        guard !name.isEmpty else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        return WebFormField(name: name, value: value)
    }

    private static func parseHeader(_ raw: String, option: String) throws -> WebFormField {
        guard let colonIdx = raw.firstIndex(of: ":") else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        let name = String(raw[..<colonIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        let value = String(raw[raw.index(after: colonIdx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        return WebFormField(name: name, value: value)
    }

    private static func parsePositiveInt(_ raw: String) throws -> Int {
        guard let value = Int(raw), value > 0 else {
            throw CLIParseError.invalidTTL(raw)
        }
        return value
    }

    private static func parsePositiveTimeout(_ raw: String) throws -> Int {
        guard let value = Int(raw), value > 0 else {
            throw CLIParseError.invalidTimeout(raw)
        }
        return value
    }

    private static func parsePort(_ raw: String) throws -> UInt16 {
        guard let value = UInt16(raw) else {
            throw CLIParseError.invalidPort(raw)
        }
        return value
    }

    private static func parseTunnelMode(_ raw: String) throws -> RemoteTunnelMode {
        guard let mode = RemoteTunnelMode(rawValue: raw.lowercased()) else {
            throw CLIParseError.invalidTunnelMode(raw)
        }
        return mode
    }

    private static func validateKey(_ name: String) throws {
        guard KeyNameValidator.isValid(name) else {
            throw CLIParseError.invalidKeyName(name)
        }
    }
}

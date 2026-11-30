import KcSecretCore
import Testing

@Suite("CLI Parser")
struct CLIParserTests {
    @Test("Parses help flags")
    func parseHelp() throws {
        #expect(try CLIParser.parse(["--help"]) == .help)
        #expect(try CLIParser.parse(["-h"]) == .help)
        #expect(try CLIParser.parse(["help"]) == .help)
    }

    @Test("Parses import-clipboard with options including ttl and once")
    func parseImportClipboard() throws {
        let cmd = try CLIParser.parse([
            "import-clipboard",
            "GEMINI_API_KEY",
            "--prefix",
            "AIza",
            "--keep-clipboard",
            "--ttl",
            "300",
            "--once",
        ])
        #expect(
            cmd == .importClipboard(
                keyName: "GEMINI_API_KEY",
                prefix: "AIza",
                keepClipboard: true,
                ttlSeconds: 300,
                oneTime: true
            )
        )

        let cmdEquals = try CLIParser.parse([
            "import-clipboard",
            "--prefix=sk-",
            "OPENAI_API_KEY",
        ])
        #expect(
            cmdEquals == .importClipboard(
                keyName: "OPENAI_API_KEY",
                prefix: "sk-",
                keepClipboard: false,
                ttlSeconds: nil,
                oneTime: false
            )
        )
    }

    @Test("Parses set, blocks --stdin, and rejects secret passed as positional CLI arg")
    func parseSet() throws {
        #expect(
            try CLIParser.parse(["set", "OPENAI_API_KEY"]) ==
                .set(keyName: "OPENAI_API_KEY", useGUI: false, ttlSeconds: nil, oneTime: false)
        )
        #expect(
            try CLIParser.parse(["set", "OPENAI_API_KEY", "--gui", "--ttl=60", "--once"]) ==
                .set(keyName: "OPENAI_API_KEY", useGUI: true, ttlSeconds: 60, oneTime: true)
        )

        #expect(throws: CLIParseError.stdinInputBlocked) {
            try CLIParser.parse(["set", "OPENAI_API_KEY", "--stdin"])
        }
        #expect(throws: CLIParseError.secretPassedAsArgument) {
            try CLIParser.parse(["set", "OPENAI_API_KEY", "sk-secret-in-argv"])
        }
    }

    @Test("Parses request subcommand with reason, gui, ttl, and once")
    func parseRequest() throws {
        let cmd = try CLIParser.parse([
            "request",
            "HN_TOKEN",
            "--reason",
            "Authenticate hn-cli session",
            "--gui",
            "--ttl",
            "600",
            "--once",
        ])
        #expect(
            cmd == .request(
                keyName: "HN_TOKEN",
                reason: "Authenticate hn-cli session",
                useGUI: true,
                ttlSeconds: 600,
                oneTime: true
            )
        )

        #expect(throws: CLIParseError.stdinInputBlocked) {
            try CLIParser.parse(["request", "HN_TOKEN", "--stdin"])
        }
        #expect(throws: CLIParseError.invalidTTL("0")) {
            try CLIParser.parse(["request", "HN_TOKEN", "--ttl", "0"])
        }
        #expect(throws: CLIParseError.invalidTTL("-10")) {
            try CLIParser.parse(["request", "HN_TOKEN", "--ttl=-10"])
        }
    }

    @Test("Parses run with -k, --key, --keys and preserves unique order")
    func parseRunLegacyFlags() throws {
        let cmd = try CLIParser.parse([
            "run",
            "-k", "FIRST_KEY",
            "--key", "SECOND_KEY",
            "--keys", "SECOND_KEY,THIRD_KEY",
            "--key=FOURTH_KEY",
            "--",
            "/usr/bin/env",
            "-u",
            "FOO",
        ])
        #expect(
            cmd == .run(
                envBindings: [
                    EnvSecretBinding(envVar: "FIRST_KEY", keyName: "FIRST_KEY"),
                    EnvSecretBinding(envVar: "SECOND_KEY", keyName: "SECOND_KEY"),
                    EnvSecretBinding(envVar: "THIRD_KEY", keyName: "THIRD_KEY"),
                    EnvSecretBinding(envVar: "FOURTH_KEY", keyName: "FOURTH_KEY"),
                ],
                fdBindings: [],
                stdinKey: nil,
                command: "/usr/bin/env",
                arguments: ["-u", "FOO"]
            )
        )
    }

    @Test("Parses run with --secret/--env mapping, --fd, and --stdin-secret")
    func parseRunUniversalDelivery() throws {
        let cmd = try CLIParser.parse([
            "run",
            "--secret", "STORED_API_KEY",
            "--env", "TARGET_API_KEY",
            "--env", "OTHER_VAR=OTHER_KEY",
            "--fd", "FD_SECRET",
            "--fd", "CUSTOM_FD=ANOTHER_KEY",
            "--stdin-secret", "PIPE_PASS",
            "--",
            "my-cli",
            "--flag",
        ])
        #expect(
            cmd == .run(
                envBindings: [
                    EnvSecretBinding(envVar: "TARGET_API_KEY", keyName: "STORED_API_KEY"),
                    EnvSecretBinding(envVar: "OTHER_VAR", keyName: "OTHER_KEY"),
                ],
                fdBindings: [
                    FDSecretBinding(envVar: "KC_SECRET_FD_FD_SECRET", keyName: "FD_SECRET"),
                    FDSecretBinding(envVar: "CUSTOM_FD", keyName: "ANOTHER_KEY"),
                ],
                stdinKey: "PIPE_PASS",
                command: "my-cli",
                arguments: ["--flag"]
            )
        )
    }

    @Test("Rejects invalid key names with exit code 2")
    func rejectsInvalidKeyNames() {
        do {
            _ = try CLIParser.parse(["status", "INVALID-KEY"])
            Issue.record("Expected invalidKeyName error")
        } catch let error as CLIParseError {
            #expect(error == .invalidKeyName("INVALID-KEY"))
            #expect(error.exitCode == 2)
        } catch {
            Issue.record("Unexpected error: \(error)")
        }

        do {
            _ = try CLIParser.parse(["run", "--keys", "VALID_KEY,9BAD", "--", "echo", "hi"])
            Issue.record("Expected invalidKeyName error")
        } catch let error as CLIParseError {
            #expect(error == .invalidKeyName("9BAD"))
            #expect(error.exitCode == 2)
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    @Test("Rejects malformed run options")
    func rejectsMalformedRun() {
        #expect(throws: CLIParseError.missingCommandSeparator) {
            try CLIParser.parse(["run", "-k", "MY_KEY", "echo", "hi"])
        }
        #expect(throws: CLIParseError.missingKeysForRun) {
            try CLIParser.parse(["run", "--", "echo", "hi"])
        }
        #expect(throws: CLIParseError.missingCommandAfterSeparator) {
            try CLIParser.parse(["run", "-k", "MY_KEY", "--"])
        }
        #expect(throws: CLIParseError.missingSecretForEnv("ONLY_VAR")) {
            try CLIParser.parse(["run", "--env", "ONLY_VAR", "--", "echo", "hi"])
        }
        #expect(throws: CLIParseError.duplicateStdinSecret) {
            try CLIParser.parse([
                "run",
                "--stdin-secret", "KEY_ONE",
                "--stdin-key", "KEY_TWO",
                "--",
                "cat",
            ])
        }
    }

    @Test("Parses status, list, and delete")
    func parseManagementCommands() throws {
        #expect(try CLIParser.parse(["status", "API_KEY"]) == .status(keyName: "API_KEY"))
        #expect(try CLIParser.parse(["list"]) == .list)
        #expect(try CLIParser.parse(["delete", "API_KEY"]) == .delete(keyName: "API_KEY"))
    }

    @Test("Parses auth and remote-request subcommands")
    func parseAuthAndRemoteRequest() throws {
        #expect(try CLIParser.parse(["auth", "init", "--label", "work-mac", "--force"]) == .auth(.initTOTP(label: "work-mac", force: true)))
        #expect(try CLIParser.parse(["auth", "status"]) == .auth(.status))
        #expect(try CLIParser.parse(["auth", "reset"]) == .auth(.reset))

        let remoteCmd = try CLIParser.parse([
            "remote-request",
            "DEPLOY_KEY",
            "--reason", "Remote mobile handoff",
            "--ttl", "600",
            "--once",
            "--timeout", "180",
            "--port", "8443",
            "--public-url", "https://host.example.ts.net",
            "--tunnel", "none",
            "--json",
        ])
        #expect(
            remoteCmd == .remoteRequest(
                keyName: "DEPLOY_KEY",
                reason: "Remote mobile handoff",
                ttlSeconds: 600,
                oneTime: true,
                timeoutSeconds: 180,
                port: 8443,
                publicURL: "https://host.example.ts.net",
                tunnelMode: .none,
                jsonOutput: true
            )
        )

        #expect(throws: CLIParseError.invalidTunnelMode("http")) {
            try CLIParser.parse(["remote-request", "DEPLOY_KEY", "--tunnel", "http"])
        }
    }
}

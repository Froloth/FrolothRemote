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

    @Test("Parses import-clipboard with options")
    func parseImportClipboard() throws {
        let cmd = try CLIParser.parse([
            "import-clipboard",
            "GEMINI_API_KEY",
            "--prefix",
            "AIza",
            "--keep-clipboard",
        ])
        #expect(cmd == .importClipboard(keyName: "GEMINI_API_KEY", prefix: "AIza", keepClipboard: true))

        let cmdEquals = try CLIParser.parse([
            "import-clipboard",
            "--prefix=sk-",
            "OPENAI_API_KEY",
        ])
        #expect(cmdEquals == .importClipboard(keyName: "OPENAI_API_KEY", prefix: "sk-", keepClipboard: false))
    }

    @Test("Parses set and rejects secret passed as positional CLI arg")
    func parseSet() throws {
        #expect(try CLIParser.parse(["set", "OPENAI_API_KEY"]) == .set(keyName: "OPENAI_API_KEY", fromStdin: false))
        #expect(try CLIParser.parse(["set", "OPENAI_API_KEY", "--stdin"]) == .set(keyName: "OPENAI_API_KEY", fromStdin: true))

        #expect(throws: CLIParseError.secretPassedAsArgument) {
            try CLIParser.parse(["set", "OPENAI_API_KEY", "sk-secret-in-argv"])
        }
    }

    @Test("Parses run with -k, --key, --keys and preserves unique order")
    func parseRun() throws {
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
                keys: ["FIRST_KEY", "SECOND_KEY", "THIRD_KEY", "FOURTH_KEY"],
                command: "/usr/bin/env",
                arguments: ["-u", "FOO"]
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

    @Test("Rejects run without separator, command, or keys")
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
    }

    @Test("Parses status, list, and delete")
    func parseManagementCommands() throws {
        #expect(try CLIParser.parse(["status", "API_KEY"]) == .status(keyName: "API_KEY"))
        #expect(try CLIParser.parse(["list"]) == .list)
        #expect(try CLIParser.parse(["delete", "API_KEY"]) == .delete(keyName: "API_KEY"))
    }
}

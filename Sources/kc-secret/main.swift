import Darwin
import KcSecretCore

let runner = AppRunner()
let exitCode = runner.run(arguments: Array(CommandLine.arguments.dropFirst()))
Darwin.exit(exitCode)

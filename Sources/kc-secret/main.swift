import Darwin
import KcSecretCore

let runner = AppRunner(daemonClient: UnixSocketIPCClient())
let exitCode = runner.run(arguments: Array(CommandLine.arguments.dropFirst()))
Darwin.exit(exitCode)

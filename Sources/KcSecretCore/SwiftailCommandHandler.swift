import Darwin
import Foundation
import KcSecretMacRuntime
import KcSecretProtocol

public struct SwiftailCommandHandler {
    private let output: any CLIOutput

    public init(output: any CLIOutput) {
        self.output = output
    }

    public func run(_ subcommand: SwiftailCLISubcommand) -> Int32 {
        switch subcommand {
        case .status:
            let dir = SwiftailTransportProvider.defaultStateDirectory()
            let provider = SwiftailTransportProvider(stateDirectory: dir)
            output.writeStdout("Swiftail state directory: \(dir.path)")
            output.writeStdout("Has identity file: \(provider.hasStoredIdentity ? "yes" : "no")")
            output.writeStdout("Registered NodeKey: \(provider.hasRegisteredIdentity ? "yes" : "no")")
            return 0

        case let .login(hostname, authKey, timeoutSeconds, reset):
            return runLogin(
                hostname: hostname,
                authKey: authKey,
                timeoutSeconds: max(15, min(timeoutSeconds, 600)),
                reset: reset
            )
        }
    }

    private func runLogin(
        hostname: String,
        authKey: String?,
        timeoutSeconds: Int,
        reset: Bool
    ) -> Int32 {
        let dir = SwiftailTransportProvider.defaultStateDirectory()
        if reset, FileManager.default.fileExists(atPath: dir.path) {
            do {
                try FileManager.default.removeItem(at: dir)
            } catch {
                output.writeStderr("Error: Failed to clear Swiftail state directory: \(error.localizedDescription)")
                return 1
            }
        }

        let provider = SwiftailTransportProvider(
            configuration: SwiftailTransportConfiguration(hostname: hostname),
            stateDirectory: dir
        )

        final class LoginBox: @unchecked Sendable {
            private let lock = NSLock()
            private let output: any CLIOutput
            private var lastURL: String?
            private var finished = false
            private var exitCode: Int32 = 0
            let semaphore = DispatchSemaphore(value: 0)

            init(output: any CLIOutput) {
                self.output = output
            }

            func emitStdout(_ line: String) {
                lock.withLock {
                    output.writeStdout(line)
                    fflush(stdout)
                }
            }

            func emitStderr(_ line: String) {
                lock.withLock {
                    output.writeStderr(line)
                    fflush(stderr)
                }
            }

            func shouldPrintURL(_ url: String) -> Bool {
                lock.withLock {
                    guard lastURL != url else { return false }
                    lastURL = url
                    return true
                }
            }

            func finish(code: Int32) {
                let signalNeeded: Bool = lock.withLock {
                    guard !finished else { return false }
                    finished = true
                    exitCode = code
                    return true
                }
                if signalNeeded {
                    semaphore.signal()
                }
            }

            var code: Int32 {
                lock.withLock { exitCode }
            }
        }

        let box = LoginBox(output: output)
        provider.setSnapshotObserver { snapshot in
            switch snapshot.state {
            case .needsLogin:
                if let url = snapshot.loginURL?.absoluteString, box.shouldPrintURL(url) {
                    box.emitStdout("LOGIN_URL: \(url)")
                }
            case .needsMachineAuth:
                box.emitStdout("NEEDS_MACHINE_AUTH: Approve this device in the Tailscale admin console.")
            case .running:
                if let fqdn = snapshot.fqdn, !fqdn.isEmpty {
                    box.emitStdout("SWIFTAIL_FQDN: \(fqdn)")
                }
                if !snapshot.addresses.isEmpty {
                    box.emitStdout("SWIFTAIL_IPS: \(snapshot.addresses.joined(separator: ","))")
                }
                if let signCmd = snapshot.tailnetLockSigningCommand {
                    box.emitStdout("TAILNET_LOCK_SIGN: \(signCmd)")
                    box.finish(code: 0)
                } else if !snapshot.isTailnetLockBlocked {
                    box.emitStdout("SWIFTAIL_READY: connected")
                    box.finish(code: 0)
                }
            case .failed:
                box.emitStderr("Error: Swiftail failed: \(snapshot.lastError ?? "unknown")")
                box.finish(code: 1)
            case .starting, .stopped:
                break
            }
        }

        do {
            try provider.start(authKey: authKey)
        } catch {
            output.writeStderr("Error: Could not start Swiftail: \(error.localizedDescription)")
            return 1
        }

        let waitResult = box.semaphore.wait(timeout: .now() + .seconds(timeoutSeconds))
        provider.stop()

        if waitResult == .timedOut {
            output.writeStderr("Error: Timed out waiting for Tailscale login after \(timeoutSeconds)s.")
            return 1
        }
        return box.code
    }
}

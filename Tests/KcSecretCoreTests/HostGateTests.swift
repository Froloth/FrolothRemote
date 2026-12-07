import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Testing
@testable import KcSecretCore

@Suite("Host Permission Gates (Xcode MCP & Zeroized Sudo)")
struct HostGateTests {

    private struct StubScreenLock: ScreenLockDetector {
        let locked: Bool
        func isScreenLocked() -> Bool { locked }
    }

    private final class UnavailableLocalAuth: LocalAuthenticator, @unchecked Sendable {
        func availability() -> LocalAuthAvailability {
            LocalAuthAvailability(canAuthenticate: false, biometryKind: "none", passcodeFallbackAvailable: false, unavailableReason: "Test")
        }
        func authenticate(reason: String) throws -> ApprovalAuthMethod {
            throw LocalAuthError.unavailable("Test")
        }
    }

    /// Mock executor that simulates `xcrun mcp-server status` and `sudo -S -k -p ""` in memory,
    /// NEVER mutating real `/Library` host state.
    private final class MockHostGateExecutor: HostGateCommandExecuting, @unchecked Sendable {
        private let lock = NSLock()
        var isEnabled: Bool
        var permittedFolders: [String]
        var recordedUnprivilegedCalls: [(executable: String, arguments: [String])] = []
        var recordedSudoCalls: [(arguments: [String], receivedPassword: String)] = []
        var sudoExitCode: Int32 = 0
        var sudoStdout: String = "Allowed folder."
        var applyEffectOnSudo: Bool = true

        init(isEnabled: Bool = false, permittedFolders: [String] = []) {
            self.isEnabled = isEnabled
            self.permittedFolders = permittedFolders
        }

        func runUnprivileged(executable: String, arguments: [String]) throws -> HostGateCommandOutput {
            lock.lock()
            recordedUnprivilegedCalls.append((executable, arguments))
            let enabledStr = isEnabled ? "enabled" : "disabled"
            let folderLines = permittedFolders.enumerated().map { idx, path in
                "  00000000-0000-4000-8000-\(String(format: "%012d", idx + 1)): \(path)"
            }.joined(separator: "\n")
            lock.unlock()

            let output = """
            Permission: \(enabledStr)
            Permitted agents:
              CD4E21CD-5771-4474-8F80-96BD1563D637: signed 2DC432GLL2 codex
            Permitted folders:
            \(folderLines)
            mcp-server: running
            """
            return HostGateCommandOutput(exitCode: 0, stdout: output, stderr: "")
        }

        func runPrivilegedSudo(arguments: [String], passwordData: inout Data) throws -> HostGateCommandOutput {
            defer { MemoryZeroizer.zeroize(&passwordData) }
            let pw = String(decoding: passwordData, as: UTF8.self)
            lock.lock()
            recordedSudoCalls.append((arguments, pw))
            if sudoExitCode == 0 && applyEffectOnSudo {
                if arguments.suffix(2) == ["mcp-server", "enable"] {
                    isEnabled = true
                } else if arguments.count >= 4,
                          arguments[arguments.count - 4] == "mcp-server",
                          arguments[arguments.count - 3] == "allow-folder",
                          (arguments.last == "--always" || arguments.last == "--for-24-hours") {
                    let folder = arguments[arguments.count - 2]
                    isEnabled = true
                    if !permittedFolders.contains(folder) {
                        permittedFolders.append(folder)
                    }
                }
            }
            let code = sudoExitCode
            let out = sudoStdout
            lock.unlock()
            return HostGateCommandOutput(exitCode: code, stdout: out, stderr: "")
        }
    }

    private final class RecordingApprover: InteractiveApprovalHandler, @unchecked Sendable {
        private let lock = NSLock()
        private var _requests: [ApprovalRequest] = []
        var onRequest: (@Sendable (ApprovalRequest) -> ApprovalDecision)?
        var onSecretRequest: (@Sendable (ApprovalRequest) -> (ApprovalDecision, Data?))?

        var requests: [ApprovalRequest] {
            lock.lock()
            defer { lock.unlock() }
            return _requests
        }

        func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision {
            lock.lock()
            _requests.append(request)
            let hook = onRequest
            lock.unlock()
            if let hook { return hook(request) }
            return .approved(method: .remoteIOSDeviceKey, cacheEligible: false, grantedAt: Date(), deviceName: "Owner iPhone")
        }

        func requestInteractiveApprovalWithSecret(_ request: ApprovalRequest) -> (decision: ApprovalDecision, secretBytes: Data?) {
            lock.lock()
            _requests.append(request)
            let secretHook = onSecretRequest
            let hook = onRequest
            lock.unlock()
            if let secretHook { return secretHook(request) }
            if let hook { return (hook(request), nil) }
            return (.approved(method: .localPasscode, cacheEligible: false, grantedAt: Date(), deviceName: nil), nil)
        }
    }

    private func makeTempDir() throws -> URL {
        let shortID = String(UUID().uuidString.prefix(8))
        let dir = URL(fileURLWithPath: "/tmp/kcs-gate-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makePeer() -> IPCPeerContext {
        IPCPeerContext(
            uid: 501,
            pid: 5151,
            processName: "design-workbench",
            signingIdentifier: "dev.oozoofrog.design-workbench",
            teamIdentifier: "TEAM123456",
            cdHashHex: "11223344",
            executablePath: "/usr/local/bin/design-workbench",
            parentLineage: [
                ProcessLineageEntry(pid: 200, ppid: 1, uid: 501, comm: "studio", executablePath: "/usr/local/bin/studio")
            ]
        )
    }

    // MARK: - 1. Path Canonicalization & Boundary Rejection

    @Test("HostGatePathValidator resolves symlinks, enforces existing directory boundaries, and rejects traversal/system paths")
    func pathCanonicalizationAndRejection() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let targetDir = dir.appendingPathComponent("Apps", isDirectory: true)
        try FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
        let canonicalTarget = targetDir.resolvingSymlinksInPath().standardizedFileURL.path

        // Symlink to valid directory resolves cleanly to canonical path.
        let symlinkURL = dir.appendingPathComponent("AppsLink")
        try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: targetDir)
        let resolved = try HostGatePathValidator.canonicalizeAndValidateDirectory(
            symlinkURL.path,
            allowedRoots: [dir.path]
        )
        #expect(resolved == canonicalTarget)

        // Regular file is rejected.
        let fileURL = dir.appendingPathComponent("README.md")
        try Data("hello".utf8).write(to: fileURL)
        #expect(throws: HostGateValidationError.notADirectory(fileURL.resolvingSymlinksInPath().path)) {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory(fileURL.path)
        }

        // Empty, control char, relative, traversal, non-existent, and protected system paths are all rejected.
        #expect(throws: HostGateValidationError.emptyPath) {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory("")
        }
        #expect(throws: HostGateValidationError.controlCharacterInPath) {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory("\(targetDir.path)\n/etc")
        }
        #expect(throws: HostGateValidationError.relativePathNotAllowed("Apps")) {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory("Apps")
        }
        #expect(throws: HostGateValidationError.traversalSegmentNotAllowed("\(targetDir.path)/../etc")) {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory("\(targetDir.path)/../etc")
        }
        #expect {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory("\(dir.path)/does-not-exist")
        } throws: { err in
            if case .directoryDoesNotExist = err as? HostGateValidationError { return true }
            return false
        }
        #expect {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory("/etc")
        } throws: { err in
            if case .restrictedSystemPath = err as? HostGateValidationError { return true }
            return false
        }
        #expect {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory("/System/Library")
        } throws: { err in
            if case .restrictedSystemPath = err as? HostGateValidationError { return true }
            return false
        }

        // Symlink escaping to /etc is rejected even when symlink itself sits inside allowed root.
        let evilSymlink = dir.appendingPathComponent("escape")
        try FileManager.default.createSymbolicLink(atPath: evilSymlink.path, withDestinationPath: "/etc")
        #expect {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory(evilSymlink.path, allowedRoots: [dir.path])
        } throws: { err in
            if case .restrictedSystemPath = err as? HostGateValidationError { return true }
            return false
        }

        // Valid directory outside allowedRoots is rejected.
        let outsideDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: outsideDir) }
        #expect {
            _ = try HostGatePathValidator.canonicalizeAndValidateDirectory(outsideDir.path, allowedRoots: [targetDir.path])
        } throws: { err in
            if case .outsideAllowedRoots = err as? HostGateValidationError { return true }
            return false
        }
    }

    // MARK: - 2. Status Parsing

    @Test("HostGateStatusParser parses real Xcode xcrun mcp-server status output including UUID-prefixed folders")
    func statusParsing() {
        let sample = """
        Permission: enabled
        Permitted agents:
          CD4E21CD-5771-4474-8F80-96BD1563D637: signed 2DC432GLL2 codex
          9ED1297F-603B-4054-B250-29CF994DBE01: signed Q6L2SF6YDW com.anthropic.claude-code
        Permitted folders:
          A70FE498-54AE-4F15-BF21-43B5D73E6F43: /Volumes/eyedisk/develop/oozoofrog/Papers
          7BE89C8F-09CB-486F-8B8F-2D8C271BD194: /Volumes/eyedisk/develop/apps/RunnersHeart\r
          0D32B6E4-0EAF-4692-AAAE-84A868EE31CB: /Volumes/eyedisk/develop/plugins/design-workbench/Apps
        mcp-server: running
        Open workspaces:
          - AgentBrowser — /Volumes/eyedisk/develop/tools/agent-browser/AgentBrowser.xcworkspace (scheme: AgentBrowser)
        """
        let status = HostGateStatusParser.parse(sample)
        #expect(status.permissionState == "enabled")
        #expect(status.isEnabled == true)
        #expect(status.serverState == "running")
        #expect(status.permittedAgentsCount == 2)
        #expect(status.permittedFolders == [
            "/Volumes/eyedisk/develop/oozoofrog/Papers",
            "/Volumes/eyedisk/develop/apps/RunnersHeart",
            "/Volumes/eyedisk/develop/plugins/design-workbench/Apps",
        ])
        #expect(status.isSatisfied(for: .xcodeMcpApprove) == true)
        #expect(status.isSatisfied(for: .xcodeMcpAllowFolder(canonicalFolderPath: "/Volumes/eyedisk/develop/plugins/design-workbench/Apps")) == true)
        #expect(status.isSatisfied(for: .xcodeMcpAllowFolder(canonicalFolderPath: "/Volumes/eyedisk/develop/other")) == false)

        let disabled = HostGateStatusParser.parse("Permission: disabled\nPermitted folders:\n")
        #expect(disabled.isEnabled == false)
        #expect(disabled.permittedFolders.isEmpty)
        #expect(disabled.isSatisfied(for: .xcodeMcpApprove) == false)
    }

    // MARK: - 3. CLI Parser

    @Test("CLIParser parses gate list and gate request and rejects invalid action/path combinations")
    func cliParserGateCommands() throws {
        #expect(try CLIParser.parse(["gate", "list"]) == .gate(.list(jsonOutput: false)))
        #expect(try CLIParser.parse(["gate", "list", "--json"]) == .gate(.list(jsonOutput: true)))

        let approve = try CLIParser.parse([
            "gate", "request", "--action", "xcode-mcp-approve", "--reason", "Enable MCP", "--remote", "--timeout", "60", "--json",
        ])
        #expect(approve == .gate(.request(
            action: .xcodeMcpApprove,
            reason: "Enable MCP",
            preferRemote: true,
            timeoutSeconds: 60,
            adminKeyName: nil,
            jsonOutput: true
        )))

        let allowFolder = try CLIParser.parse([
            "gate", "request", "--action", "xcode-mcp-allow-folder", "--path", "/tmp/demo", "--reason", "Studio", "--json",
        ])
        #expect(allowFolder == .gate(.request(
            action: .xcodeMcpAllowFolder(canonicalFolderPath: "/tmp/demo"),
            reason: "Studio",
            preferRemote: false,
            timeoutSeconds: 95,
            adminKeyName: nil,
            jsonOutput: true
        )))

        #expect(throws: CLIParseError.invalidGateAction("rm -rf /")) {
            _ = try CLIParser.parse(["gate", "request", "--action", "rm -rf /"])
        }
        #expect(throws: CLIParseError.missingRequiredOption("--path", subcommand: "gate request")) {
            _ = try CLIParser.parse(["gate", "request", "--action", "xcode-mcp-allow-folder"])
        }
        #expect(throws: CLIParseError.conflictingOptions("--action xcode-mcp-approve", "--path")) {
            _ = try CLIParser.parse(["gate", "request", "--action", "xcode-mcp-approve", "--path", "/tmp"])
        }
    }

    // MARK: - 4. Strict Approval, WYSIWYS Inspection, Zeroized Sudo & Verification

    @Test("DaemonService enforces .strict approval, surfaces pending gates, runs zeroized sudo -S -k -p \"\", and verifies status")
    func brokerHostGateEndToEndMocked() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let targetFolder = dir.appendingPathComponent("Apps", isDirectory: true)
        try FileManager.default.createDirectory(at: targetFolder, withIntermediateDirectories: true)
        let canonicalFolder = targetFolder.resolvingSymlinksInPath().standardizedFileURL.path

        let adminPassword = "super-secret-admin-pw-999111"
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(
            title: "Host Admin Password",
            envKey: HostGateBroker.defaultAdminSecretKeyName,
            secret: adminPassword
        )

        let peer = makePeer()
        let cache = SessionApprovalCache()
        // Pre-warm session cache; .strict host gate MUST NEVER be satisfied by session cache.
        cache.recordApproval(keys: [HostGateBroker.defaultAdminSecretKeyName], grantedAt: Date())

        let mockExecutor = MockHostGateExecutor(isEnabled: true, permittedFolders: [])
        let broker = HostGateBroker(executor: mockExecutor, allowedRoots: [dir.path])
        let approver = RecordingApprover()

        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            cache: cache,
            localAuthenticator: UnavailableLocalAuth(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: approver,
            hostGateBroker: broker,
            initiallyUnlocked: true
        )

        // While approval is in flight, `list_host_gates` must report the pending gate metadata.
        final class PendingCapture: @unchecked Sendable {
            let lock = NSLock()
            var countDuringApproval: Int = 0
            var pathDuringApproval: String?
        }
        let pendingCapture = PendingCapture()
        approver.onRequest = { _ in
            let listResp = daemon.handle(IPCRequestEnvelope(method: .listHostGates), peer: peer)
            pendingCapture.lock.lock()
            pendingCapture.countDuringApproval = listResp.hostGateListResult?.pendingGates.count ?? 0
            pendingCapture.pathDuringApproval = listResp.hostGateListResult?.pendingGates.first?.action.canonicalFolderPath
            pendingCapture.lock.unlock()
            return .approved(method: .remoteIOSDeviceKey, cacheEligible: false, grantedAt: Date(), deviceName: "Owner iPhone")
        }

        let symlinkFolder = dir.appendingPathComponent("AppsAlias")
        try FileManager.default.createSymbolicLink(at: symlinkFolder, withDestinationURL: targetFolder)

        let resp = daemon.handle(
            IPCRequestEnvelope(
                method: .requestHostGate,
                hostGateRequest: IPCHostGateRequest(
                    action: .xcodeMcpAllowFolder(canonicalFolderPath: symlinkFolder.path),
                    reason: "Allow DesignWorkbench Studio Apps folder",
                    timeoutSeconds: 60,
                    adminSecretKeyName: HostGateBroker.defaultAdminSecretKeyName
                )
            ),
            peer: peer
        )
        #expect(resp.ok)
        let gateRes = try #require(resp.hostGateResult)
        #expect(gateRes.alreadySatisfied == false)
        #expect(gateRes.executed == true)
        #expect(gateRes.verified == true)
        #expect(gateRes.action == .xcodeMcpAllowFolder(canonicalFolderPath: canonicalFolder))
        #expect(gateRes.approvedBy == ApprovalAuthMethod.remoteIOSDeviceKey)
        #expect(gateRes.deviceName == "Owner iPhone")
        #expect(gateRes.beforeStatus.permittedFolders.isEmpty)
        #expect(gateRes.afterStatus.permittedFolders.contains(canonicalFolder))

        // Pending gate was visible during approval and cleaned up immediately afterwards.
        #expect(pendingCapture.countDuringApproval == 1)
        #expect(pendingCapture.pathDuringApproval == canonicalFolder)
        #expect(daemon.currentPendingHostGates().isEmpty)

        // Verify .strict WYSIWYS approval request details.
        #expect(approver.requests.count == 1)
        let approvalReq = try #require(approver.requests.first)
        #expect(approvalReq.actionKind == .hostGate)
        #expect(approvalReq.requiredAuthLevel == .strict)
        #expect(approvalReq.requiresHighAssuranceApproval == true)
        #expect(approvalReq.leaseScopeDigest == HostGateAction.xcodeMcpAllowFolder(canonicalFolderPath: canonicalFolder).scopeDigest)
        #expect(approvalReq.reason?.contains(canonicalFolder) == true)
        #expect(approvalReq.reason?.contains("permission=enabled") == true)

        // Verify exact sudo argv (`-S -k -p "" /usr/bin/xcrun mcp-server allow-folder <canonical> --always`) and zero password in argv.
        #expect(mockExecutor.recordedSudoCalls.count == 1)
        let sudoCall = try #require(mockExecutor.recordedSudoCalls.first)
        #expect(sudoCall.arguments == ["-S", "-k", "-p", "", "/usr/bin/xcrun", "mcp-server", "allow-folder", canonicalFolder, "--always"])
        #expect(!sudoCall.arguments.contains(adminPassword))
        #expect(sudoCall.receivedPassword == adminPassword)

        // Re-requesting the now-permitted folder returns `alreadySatisfied: true` with zero extra approvals or sudo calls.
        let secondResp = daemon.handle(
            IPCRequestEnvelope(
                method: .requestHostGate,
                hostGateRequest: IPCHostGateRequest(
                    action: .xcodeMcpAllowFolder(canonicalFolderPath: canonicalFolder),
                    reason: "Idempotent check"
                )
            ),
            peer: peer
        )
        #expect(secondResp.ok)
        #expect(secondResp.hostGateResult?.alreadySatisfied == true)
        #expect(secondResp.hostGateResult?.executed == false)
        #expect(approver.requests.count == 1)
        #expect(mockExecutor.recordedSudoCalls.count == 1)

        // Verify direct `executeApproved` zeroizes the caller's Data buffer in-place.
        var secretBuf = Data(adminPassword.utf8)
        _ = try broker.executeApproved(action: .xcodeMcpApprove, adminPasswordBytes: &secretBuf)
        #expect(secretBuf.allSatisfy { $0 == 0 })
    }

    // MARK: - 5. MCP & CLI AppRunner End-to-End (Zero Plaintext Exposure)

    @Test("MCP list_pending_host_gates / request_host_gate_approval and CLI gate commands work end-to-end without leaking password")
    func mcpAndCLIEndToEndHostGate() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let targetFolder = dir.appendingPathComponent("StudioApps", isDirectory: true)
        try FileManager.default.createDirectory(at: targetFolder, withIntermediateDirectories: true)
        let canonicalFolder = targetFolder.resolvingSymlinksInPath().standardizedFileURL.path

        let adminPassword = "mcp-gate-admin-secret-never-leak-777"
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(
            title: "Host Admin Password",
            envKey: HostGateBroker.defaultAdminSecretKeyName,
            secret: adminPassword
        )

        let mockExecutor = MockHostGateExecutor(isEnabled: false, permittedFolders: [])
        let broker = HostGateBroker(executor: mockExecutor, allowedRoots: [dir.path])
        let approver = RecordingApprover()
        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            localAuthenticator: UnavailableLocalAuth(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: approver,
            hostGateBroker: broker,
            initiallyUnlocked: true
        )

        let socketURL = dir.appendingPathComponent("ipc.sock")
        let server = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            daemon.handle(req, peer: peer)
        }
        try server.start()
        defer { server.stop() }

        let ipcClient = UnixSocketIPCClient(socketURL: socketURL, timeoutSeconds: 5)
        let mcp = ZeroPlaintextMCPServer(ipcClient: ipcClient)

        // 1. MCP list_pending_host_gates
        let listResp = try #require(mcp.handleJSONRPCObject([
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": ["name": "list_pending_host_gates", "arguments": [:]],
        ]))
        let listText = try #require(((listResp["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(!listText.contains(adminPassword))
        let listJSON = try #require(JSONSerialization.jsonObject(with: Data(listText.utf8)) as? [String: Any])
        #expect(listJSON["pendingCount"] as? Int == 0)
        #expect((listJSON["status"] as? [String: Any])?["isEnabled"] as? Bool == false)

        // 2. MCP request_host_gate_approval (denied first -> zero sudo calls)
        approver.onRequest = { _ in .denied(reason: "Owner rejected") }
        let deniedResp = try #require(mcp.handleJSONRPCObject([
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": [
                "name": "request_host_gate_approval",
                "arguments": [
                    "action": "xcode-mcp-allow-folder",
                    "path": targetFolder.path,
                    "reason": "Test deny",
                ],
            ],
        ]))
        #expect((deniedResp["result"] as? [String: Any])?["isError"] as? Bool == true)
        #expect(mockExecutor.recordedSudoCalls.isEmpty)

        // 3. MCP request_host_gate_approval (approved via default zero-storage ephemeral mode -> executed & verified, zero password leak)
        approver.onSecretRequest = { _ in
            (
                .approved(method: .localPasscode, cacheEligible: false, grantedAt: Date(), deviceName: nil),
                Data(adminPassword.utf8)
            )
        }
        let approveResp = try #require(mcp.handleJSONRPCObject([
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": [
                "name": "request_host_gate_approval",
                "arguments": [
                    "action": "xcode-mcp-allow-folder",
                    "path": targetFolder.path,
                    "reason": "Approve StudioApps",
                ],
            ],
        ]))
        let approveResult = try #require(approveResp["result"] as? [String: Any])
        #expect(approveResult["isError"] as? Bool != true)
        let approveText = try #require((approveResult["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(!approveText.contains(adminPassword))
        let approveJSON = try #require(JSONSerialization.jsonObject(with: Data(approveText.utf8)) as? [String: Any])
        #expect(approveJSON["action"] as? String == "xcode-mcp-allow-folder")
        #expect(approveJSON["canonicalFolderPath"] as? String == canonicalFolder)
        #expect(approveJSON["executed"] as? Bool == true)
        #expect(approveJSON["verified"] as? Bool == true)

        // 4. CLI AppRunner `kc-secret gate list --json` and `kc-secret gate request --action xcode-mcp-approve --json`
        final class CapturingCLIOutput: CLIOutput {
            var stdout: [String] = []
            var stderr: [String] = []
            func writeStdout(_ line: String) { stdout.append(line) }
            func writeStderr(_ line: String) { stderr.append(line) }
        }
        let cliOut = CapturingCLIOutput()
        let runner = AppRunner(store: vault, output: cliOut, daemonClient: ipcClient)
        #expect(runner.run(arguments: ["gate", "list", "--json"]) == 0)
        let cliListLine = try #require(cliOut.stdout.last)
        #expect(!cliListLine.contains(adminPassword))
        let cliListJSON = try #require(JSONSerialization.jsonObject(with: Data(cliListLine.utf8)) as? [String: Any])
        #expect(cliListJSON["ok"] as? Bool == true)
        let folders = try #require((cliListJSON["status"] as? [String: Any])?["permitted_folders"] as? [String])
        #expect(folders.contains(canonicalFolder))

        #expect(runner.run(arguments: ["gate", "request", "--action", "xcode-mcp-approve", "--json"]) == 0)
        let cliApproveLine = try #require(cliOut.stdout.last)
        #expect(!cliApproveLine.contains(adminPassword))
        let cliApproveJSON = try #require(JSONSerialization.jsonObject(with: Data(cliApproveLine.utf8)) as? [String: Any])
        #expect(cliApproveJSON["ok"] as? Bool == true)
        #expect(cliApproveJSON["already_satisfied"] as? Bool == true)
    }

    // MARK: - 6. Ephemeral Zero-Storage Remote E2EE Admin Password Delivery + Fail-Closed Verifier + Local Queue

    @Test("Remote iPhone E2EE delivers one-time admin password on locked Mac with EMPTY Vault and blocks secret-less/Watch/NCE approvals")
    func remoteEphemeralE2EEAdminPasswordAndFailClosedChecks() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let targetFolder = dir.appendingPathComponent("RemoteApps", isDirectory: true)
        try FileManager.default.createDirectory(at: targetFolder, withIntermediateDirectories: true)
        let canonicalFolder = targetFolder.resolvingSymlinksInPath().standardizedFileURL.path

        // Completely EMPTY Vault — NO pre-registered admin password!
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("empty-vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )
        #expect(try vault.listRecords().isEmpty)

        let macDeviceID = UUID()
        let iphoneDeviceID = UUID()
        let watchDeviceID = UUID()
        let iphoneSigner = SoftwareDeviceKeyProvider()
        let watchSigner = SoftwareDeviceKeyProvider()
        let iphoneDescriptor = DeviceKeyDescriptor(
            deviceID: iphoneDeviceID,
            deviceName: "Owner iPhone 17",
            publicKeyX963: try iphoneSigner.publicKeyX963()
        )
        let watchDescriptor = DeviceKeyDescriptor(
            deviceID: watchDeviceID,
            deviceName: "Owner Watch",
            publicKeyX963: try watchSigner.publicKeyX963()
        )

        let ephemeralAdminPW = "ephemeral-one-time-admin-pw-314159"
        let mockExecutor = MockHostGateExecutor(isEnabled: true, permittedFolders: [])
        let broker = HostGateBroker(executor: mockExecutor, allowedRoots: [dir.path])

        final class CapturedDispatches: @unchecked Sendable {
            let lock = NSLock()
            var envelopes: [HybridApprovalDispatchEnvelope] = []
        }
        let captured = CapturedDispatches()

        let orchestratorBox = Box<HybridApprovalOrchestrator>()
        let orchestrator = HybridApprovalOrchestrator(
            pairedDevices: { [iphoneDescriptor, watchDescriptor] },
            swiftailDispatcher: { envelope in
                captured.lock.lock()
                captured.envelopes.append(envelope)
                captured.lock.unlock()

                let req = envelope.request
                let digest = CanonicalRequestDigest.compute(for: req, challengeNonce: envelope.challengeNonce)

                // 1. First, verify a malicious/older Watch `.approve` with nil secret is REJECTED and does NOT kill the race!
                if let watchBad = try? SignedRemoteApprovalResponse.createSigned(
                    requestID: req.id,
                    deviceID: watchDeviceID,
                    deviceClass: .watch,
                    requestDigest: digest,
                    action: .approve,
                    challengeNonce: envelope.challengeNonce,
                    using: watchSigner
                ) {
                    _ = orchestratorBox.value?.arbiter.submitRemoteResponse(watchBad)
                }

                // 2. Also verify a secret-less iPhone `.approve` is REJECTED and does NOT kill the race!
                if let iphoneNoSecret = try? SignedRemoteApprovalResponse.createSigned(
                    requestID: req.id,
                    deviceID: iphoneDeviceID,
                    deviceClass: .iPhone,
                    requestDigest: digest,
                    action: .approve,
                    challengeNonce: envelope.challengeNonce,
                    using: iphoneSigner
                ) {
                    _ = orchestratorBox.value?.arbiter.submitRemoteResponse(iphoneNoSecret)
                }

                // 3. Finally, iPhone submits a properly signed `.submitSecret` sealed via shared EphemeralSecretHandoffCodec!
                if let recipientKey = req.macEphemeralPublicKey,
                   let sealedBox = try? EphemeralSecretHandoffCodec.seal(
                       secret: ephemeralAdminPW,
                       recipientPublicKeyData: recipientKey,
                       requestID: req.id
                   ),
                   let validResp = try? SignedRemoteApprovalResponse.createSigned(
                       requestID: req.id,
                       deviceID: iphoneDeviceID,
                       deviceClass: .iPhone,
                       requestDigest: digest,
                       action: .submitSecret,
                       challengeNonce: envelope.challengeNonce,
                       encryptedSecret: sealedBox,
                       using: iphoneSigner
                   ) {
                    _ = orchestratorBox.value?.arbiter.submitRemoteResponse(validResp)
                }
            },
            requesterDeviceID: macDeviceID,
            pollInterval: 0.01,
            defaultTimeoutSeconds: 5
        )
        orchestratorBox.value = orchestrator

        // Locked Mac (`initiallyUnlocked: false`, `screenLocked: true`) with EMPTY Vault!
        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            localAuthenticator: UnavailableLocalAuth(),
            remoteChannel: orchestrator,
            screenLockDetector: StubScreenLock(locked: true),
            hostGateBroker: broker,
            settings: RemoteSecuritySettings(allowRemoteIOSUnlock: true, allowWatchHighRiskApprovals: true),
            initiallyUnlocked: false
        )

        let resp = daemon.handle(
            IPCRequestEnvelope(
                method: .requestHostGate,
                hostGateRequest: IPCHostGateRequest(
                    action: .xcodeMcpAllowFolder(canonicalFolderPath: targetFolder.path),
                    reason: "Remote zero-storage Studio folder allow",
                    allowRemoteUnlock: true,
                    timeoutSeconds: 30
                )
            ),
            peer: makePeer()
        )
        #expect(resp.ok)
        let gateRes = try #require(resp.hostGateResult)
        #expect(gateRes.executed == true)
        #expect(gateRes.verified == true)
        #expect(gateRes.approvedBy == ApprovalAuthMethod.remoteIOSDeviceKey)
        #expect(gateRes.deviceName == "Owner iPhone 17")
        #expect(gateRes.afterStatus.permittedFolders.contains(canonicalFolder))

        // Confirm admin password was NEVER persisted into Vault and WAS passed to sudo -S -k -p "".
        #expect(try vault.listRecords().isEmpty)
        #expect(mockExecutor.recordedSudoCalls.count == 1)
        #expect(mockExecutor.recordedSudoCalls[0].receivedPassword == ephemeralAdminPW)
        #expect(!mockExecutor.recordedSudoCalls[0].arguments.contains(ephemeralAdminPW))

        // Inspect dispatched ApprovalRequest invariants + surface policies (Watch & NCE).
        let dispatched = try #require(captured.envelopes.first?.request)
        #expect(dispatched.requiresEphemeralSecretInput == true)
        #expect(dispatched.keys.isEmpty)
        #expect(dispatched.requesterDeviceID == macDeviceID)
        #expect(dispatched.macEphemeralPublicKey != nil)
        #expect(dispatched.allowWatchHighRiskApprovals == false)
        #expect(dispatched.leaseScopeDigest == HostGateAction.xcodeMcpAllowFolder(canonicalFolderPath: canonicalFolder).scopeDigest)

        let presentation = ApprovalPresentation(request: dispatched)
        let permissiveSettings = DeviceSettings(allowWatchHighRiskApprovals: true)
        #expect(presentation.blockReason(deviceClass: .watch, settings: permissiveSettings) != nil)
        #expect(presentation.blockReason(deviceClass: .iPhone, settings: permissiveSettings) == nil)
        #expect(PushApprovalActionID.availableActions(for: presentation, deviceClass: .iPhone, settings: permissiveSettings) == [.openApp, .deny])

        // Direct verifier unit assertions for fail-closed checks.
        let nonce = Data(repeating: 0xAB, count: 32)
        let digest = CanonicalRequestDigest.compute(for: dispatched, challengeNonce: nonce)
        let secretlessSubmit = try SignedRemoteApprovalResponse.createSigned(
            requestID: dispatched.id,
            deviceID: iphoneDeviceID,
            deviceClass: .iPhone,
            requestDigest: digest,
            action: .submitSecret,
            challengeNonce: nonce,
            encryptedSecret: nil,
            using: iphoneSigner
        )
        #expect(throws: RemoteApprovalVerificationError.missingEncryptedSecret) {
            _ = try RemoteApprovalVerifier.verify(
                response: secretlessSubmit,
                expectedRequest: dispatched,
                expectedChallengeNonce: nonce,
                pairedDevice: iphoneDescriptor
            )
        }

        // Local ApprovalQueueController.resolveWithSecret zeroizes caller buffer and delivers secret cleanly.
        let readySem = DispatchSemaphore(value: 0)
        let queue = ApprovalQueueController(
            localAuthenticator: UnavailableLocalAuth(),
            timeoutSeconds: 10,
            onQueueChanged: { items in
                if items.contains(where: { $0.id == dispatched.id }) {
                    readySem.signal()
                }
            }
        )
        let queueResult = Box<(ApprovalDecision, Data?)>()
        let doneSem = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            queueResult.value = queue.requestInteractiveApprovalWithSecret(dispatched)
            doneSem.signal()
        }
        #expect(readySem.wait(timeout: .now() + 5) == .success)
        var localBuf = Data("local-mac-pw-123".utf8)
        let localDecision = queue.resolveWithSecret(requestID: dispatched.id, secretBytes: &localBuf)
        #expect(localDecision.isApproved)
        #expect(localBuf.allSatisfy { $0 == 0 })
        #expect(doneSem.wait(timeout: .now() + 5) == .success)
        var receivedBytes = try #require(queueResult.value?.1)
        #expect(String(decoding: receivedBytes, as: UTF8.self) == "local-mac-pw-123")
        MemoryZeroizer.zeroize(&receivedBytes)

        // Newline injection and wrong sudo password classification.
        var badPW = Data("pw\nwhoami".utf8)
        #expect(throws: HostGateBrokerError.invalidAdminPassword) {
            _ = try broker.executeApproved(action: .xcodeMcpApprove, adminPasswordBytes: &badPW)
        }
        #expect(badPW.allSatisfy { $0 == 0 })

        mockExecutor.sudoExitCode = 1
        mockExecutor.sudoStdout = "Sorry, try again."
        var wrongPW = Data("wrong-pw".utf8)
        #expect(throws: HostGateBrokerError.sudoAuthenticationFailed) {
            _ = try broker.executeApproved(action: .xcodeMcpApprove, adminPasswordBytes: &wrongPW)
        }
        #expect(wrongPW.allSatisfy { $0 == 0 })
    }

    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var _value: T?
        var value: T? {
            get { lock.lock(); defer { lock.unlock() }; return _value }
            set { lock.lock(); _value = newValue; lock.unlock() }
        }
    }
}

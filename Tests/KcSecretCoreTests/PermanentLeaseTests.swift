import CryptoKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Testing
@testable import KcSecretCore

@Suite("Permanent Capability Leases")
struct PermanentLeaseTests {

    private final class MutableMonotonicClock: @unchecked Sendable {
        private let lock = NSLock()
        private var current: ContinuousClock.Instant = ContinuousClock.now
        func now() -> ContinuousClock.Instant { lock.lock(); defer { lock.unlock() }; return current }
        func advance(by duration: Duration) { lock.lock(); current = current.advanced(by: duration); lock.unlock() }
    }

    private final class MutableWallClock: @unchecked Sendable {
        private let lock = NSLock()
        private var current: Date
        init(_ initial: Date) { self.current = initial }
        func now() -> Date { lock.lock(); defer { lock.unlock() }; return current }
        func advance(by seconds: TimeInterval) { lock.lock(); current = current.addingTimeInterval(seconds); lock.unlock() }
    }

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

    private final class RecordingInteractiveApprover: InteractiveApprovalHandler, @unchecked Sendable {
        private let lock = NSLock()
        private var _requests: [ApprovalRequest] = []
        var decision: ApprovalDecision

        init(decision: ApprovalDecision = .approved(method: .localBiometrics, cacheEligible: false, grantedAt: Date(), deviceName: "Test Mac")) {
            self.decision = decision
        }

        var requests: [ApprovalRequest] {
            lock.lock()
            defer { lock.unlock() }
            return _requests
        }

        func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision {
            lock.lock()
            _requests.append(request)
            let d = decision
            lock.unlock()
            return d
        }
    }

    private final class EchoMockHTTPClient: WebHTTPClient, @unchecked Sendable {
        func perform(_ request: WebHTTPRequest) throws -> WebHTTPResponse {
            let auth = request.headers["Authorization"] ?? ""
            return WebHTTPResponse(
                statusCode: 200,
                finalURL: request.url,
                headers: ["Content-Type": "application/json"],
                body: Data("{\"ok\":true,\"auth\":\"\(auth)\"}".utf8),
                setCookies: []
            )
        }
    }

    private func makeTempDir() throws -> URL {
        let shortID = String(UUID().uuidString.prefix(8))
        let dir = URL(fileURLWithPath: "/tmp/kcs-perm-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makePeer(
        executablePath: String = "/usr/local/bin/agent-runner",
        lineage: [ProcessLineageEntry] = [ProcessLineageEntry(pid: 100, ppid: 1, uid: 501, comm: "runner", executablePath: "/usr/local/bin/runner")]
    ) -> IPCPeerContext {
        IPCPeerContext(
            uid: 501,
            pid: 4242,
            processName: "agent-runner",
            signingIdentifier: "com.example.runner",
            teamIdentifier: "TEAM123456",
            cdHashHex: "aabbccdd",
            executablePath: executablePath,
            parentLineage: lineage
        )
    }

    // MARK: - 1. CLI Parser

    @Test("CLIParser parses --permanent and lease list, and rejects --permanent with --uses or --ttl")
    func cliParserPermanentLeaseAndList() throws {
        let parsed = try CLIParser.parse([
            "lease", "issue",
            "--keys", "GEMINI_API_KEY",
            "--exec", "/usr/local/bin/gemini-api",
            "--permanent",
            "--reason", "RunnersHeart recurring assets",
            "--json",
        ])
        guard case let .lease(.issue(keys, actions, _, _, maxDepth, _, reason, _, permanent, jsonOutput)) = parsed else {
            Issue.record("Expected .lease(.issue)")
            return
        }
        #expect(keys == ["GEMINI_API_KEY"])
        #expect(actions == [.exec(binaryPaths: ["/usr/local/bin/gemini-api"], allowShell: false)])
        #expect(maxDepth == 0)
        #expect(reason == "RunnersHeart recurring assets")
        #expect(permanent == true)
        #expect(jsonOutput == true)

        let listJSON = try CLIParser.parse(["lease", "list", "--json"])
        #expect(listJSON == .lease(.list(jsonOutput: true)))

        let listPlain = try CLIParser.parse(["lease", "list"])
        #expect(listPlain == .lease(.list(jsonOutput: false)))

        #expect(throws: CLIParseError.conflictingOptions("--permanent", "--uses")) {
            _ = try CLIParser.parse([
                "lease", "issue", "--keys", "GEMINI_API_KEY", "--exec", "/usr/bin/env", "--permanent", "--uses", "5",
            ])
        }
        #expect(throws: CLIParseError.conflictingOptions("--permanent", "--ttl")) {
            _ = try CLIParser.parse([
                "lease", "issue", "--keys", "GEMINI_API_KEY", "--exec", "/usr/bin/env", "--permanent", "--ttl", "600",
            ])
        }
    }

    // MARK: - 2. Strict Explicit Approval & Clear Permanent Labeling

    @Test("Permanent lease issuance always requires .strict approval, bypasses session cache, and labels approval cards")
    func permanentLeaseRequiresStrictApprovalAndLabelsCard() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(title: "Gemini", envKey: "GEMINI_API_KEY", secret: "gm_live_secret_value_99999")

        let cache = SessionApprovalCache()
        let peer = makePeer()
        // Pre-warm session cache for the same key and caller identity.
        cache.recordApproval(keys: ["GEMINI_API_KEY"], grantedAt: Date())
        cache.recordApproval(
            for: ApprovalRequest(
                keys: ["GEMINI_API_KEY"],
                action: "issue_lease",
                callerProcess: peer.processName,
                callerIdentityDigest: peer.identityDigest
            ),
            grantedAt: Date()
        )

        let approver = RecordingInteractiveApprover()
        let leaseStore = EncryptedPermanentLeaseStore(
            fileURL: dir.appendingPathComponent("permanent-leases.v2.json"),
            keyProvider: InMemoryPermanentLeaseKeyProvider()
        )
        let registry = CapabilityLeaseRegistry(persistence: leaseStore)
        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            cache: cache,
            localAuthenticator: UnavailableLocalAuth(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: approver,
            leaseRegistry: registry,
            initiallyUnlocked: true
        )

        let req = IPCRequestEnvelope(
            method: .issueLease,
            leaseIssue: IPCLeaseIssueRequest(
                keys: ["GEMINI_API_KEY"],
                allowedActions: [.exec(binaryPaths: ["/usr/local/bin/gemini-api"], allowShell: false)],
                reason: "Recurring RunnersHeart generation",
                permanent: true
            )
        )
        let resp = daemon.handle(req, peer: peer)
        #expect(resp.ok)
        let issued = try #require(resp.leaseIssued)
        #expect(issued.permanent == true)
        #expect(issued.expiresAt == nil)
        #expect(issued.remainingUses == nil)

        // Must have prompted owner explicitly (session cache bypassed!) with .strict level & clear permanent labeling.
        #expect(approver.requests.count == 1)
        let approvalReq = try #require(approver.requests.first)
        #expect(approvalReq.requiredAuthLevel == .strict)
        #expect(approvalReq.isPermanentLease == true)
        #expect(approvalReq.requiresHighAssuranceApproval == true)
        #expect(approvalReq.leaseScopeDigest?.contains("|permanent=true|") == true)
        #expect(approvalReq.commandSummary?.contains("영구 리스 · 만료 없음 · 횟수 제한 없음") == true)
        #expect(approvalReq.reason?.contains("영구 리스 · 만료 없음 · 횟수 제한 없음") == true)

        let presentation = ApprovalPresentation(request: approvalReq)
        #expect(presentation.actionTitle == "영구 리스 · 만료 없음 · 횟수 제한 없음")
        #expect(presentation.allowsSessionApproval == false)
    }

    // MARK: - 3. Unlimited Repeated Exec & HTTP Use Beyond Caps + Strict Scope & Caller Binding

    @Test("Permanent lease permits >100 repeated exec/http uses past 86,400s while enforcing scope and caller binding")
    func permanentLeaseUnlimitedRepeatedUseAndScopeEnforcement() throws {
        let monoClock = MutableMonotonicClock()
        let wallClock = MutableWallClock(Date(timeIntervalSince1970: 1_750_000_000))
        let registry = CapabilityLeaseRegistry(
            nowWall: { wallClock.now() },
            nowMonotonic: { monoClock.now() }
        )

        let lease = try registry.issueLease(
            keys: ["GEMINI_API_KEY"],
            allowedActions: [
                .exec(binaryPaths: ["/usr/local/bin/gemini-api"], allowShell: false),
                .httpProxy(domains: ["generativelanguage.googleapis.com"], methods: ["POST"], pathPrefixes: ["/v1beta"]),
            ],
            holderDigest: "holder-alpha",
            maxUses: 1,
            ttlSeconds: 1,
            maxDepth: 1,
            permanent: true,
            callerProcess: "runnersheart",
            reason: "Standing Gemini access"
        )
        #expect(lease.isPermanent == true)
        #expect(lease.expiresAt == nil)
        #expect(lease.remainingUses == nil)

        // Advance both monotonic and wall clocks by 30 days (well past the 86,400s temporary cap).
        monoClock.advance(by: .seconds(86_400 * 30))
        wallClock.advance(by: 86_400 * 30)

        // 110 exec uses + 110 HTTP uses (well past the 100-use temporary cap).
        for _ in 0..<110 {
            let r1 = try registry.consumeForExecution(
                leaseID: lease.id,
                callerDigest: "holder-alpha",
                command: "/usr/local/bin/gemini-api",
                arguments: ["generate"],
                requestedKeys: ["GEMINI_API_KEY"]
            )
            #expect(r1.isPermanent == true)
            #expect(r1.remainingUses == nil)

            let r2 = try registry.consumeForHTTP(
                leaseID: lease.id,
                callerDigest: "holder-alpha",
                keyName: "GEMINI_API_KEY",
                domain: "generativelanguage.googleapis.com",
                method: "POST",
                path: "/v1beta/models"
            )
            #expect(r2.isPermanent == true)
            #expect(r2.remainingUses == nil)
        }
        #expect(registry.lease(id: lease.id)?.usedCount == 220)

        // Strict caller identity, key, binary, and domain isolation remain enforced.
        #expect(throws: CapabilityLeaseError.callerIdentityMismatch) {
            _ = try registry.consumeForExecution(
                leaseID: lease.id,
                callerDigest: "holder-imposter",
                command: "/usr/local/bin/gemini-api",
                arguments: [],
                requestedKeys: ["GEMINI_API_KEY"]
            )
        }
        #expect {
            _ = try registry.consumeForExecution(
                leaseID: lease.id,
                callerDigest: "holder-alpha",
                command: "/usr/bin/curl",
                arguments: [],
                requestedKeys: ["GEMINI_API_KEY"]
            )
        } throws: { err in
            if case .scopeEscalation = err as? CapabilityLeaseError { return true }
            return false
        }
        #expect {
            _ = try registry.consumeForHTTP(
                leaseID: lease.id,
                callerDigest: "holder-alpha",
                keyName: "GEMINI_API_KEY",
                domain: "evil.example.com",
                method: "POST",
                path: "/v1beta/models"
            )
        } throws: { err in
            if case .scopeEscalation = err as? CapabilityLeaseError { return true }
            return false
        }

        // Delegating from a permanent parent always creates a bounded finite child.
        let child = try registry.delegateLease(
            parentLeaseID: lease.id,
            callerDigest: "holder-alpha",
            toHolderDigest: "holder-sub",
            keys: ["GEMINI_API_KEY"],
            allowedActions: [.exec(binaryPaths: ["/usr/local/bin/gemini-api"], allowShell: false)],
            uses: 2,
            ttlSeconds: 60
        )
        #expect(child.isPermanent == false)
        #expect(child.remainingUses == 2)
        #expect(child.expiresAt != nil)
    }

    // MARK: - 4. Encrypted Persistence Across Restart, Tamper Rejection & Revocation

    @Test("Permanent leases persist encrypted across restarts, survive vault lock, fail closed on tamper, and persist revocation")
    func permanentLeasePersistenceTamperAndRevocation() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let secret = "gm_ultra_secret_never_persist_42"
        let keyProvider = InMemoryPermanentLeaseKeyProvider()
        let leaseFile = dir.appendingPathComponent("permanent-leases.v2.json")
        let leaseStore = EncryptedPermanentLeaseStore(fileURL: leaseFile, keyProvider: keyProvider)

        let masterKeyStore = InMemoryMasterKeyStore()
        let vaultFile = dir.appendingPathComponent("vault.v2.json")
        let vault1 = EncryptedVaultStore(vaultURL: vaultFile, masterKeyStore: masterKeyStore)
        _ = try vault1.putRecord(title: "Gemini", envKey: "GEMINI_API_KEY", secret: secret)

        let peer = makePeer()
        let registry1 = CapabilityLeaseRegistry(persistence: leaseStore)
        let daemon1 = DaemonService(
            store: vault1,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit1.json")),
            localAuthenticator: UnavailableLocalAuth(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: RecordingInteractiveApprover(),
            leaseRegistry: registry1,
            webHTTPClient: EchoMockHTTPClient(),
            initiallyUnlocked: true
        )

        // Issue one temporary lease and one permanent lease.
        let tempResp = daemon1.handle(
            IPCRequestEnvelope(
                method: .issueLease,
                leaseIssue: IPCLeaseIssueRequest(
                    keys: ["GEMINI_API_KEY"],
                    allowedActions: [.exec(binaryPaths: ["/bin/sh"], allowShell: true)],
                    maxUses: 3,
                    ttlSeconds: 300,
                    permanent: false
                )
            ),
            peer: peer
        )
        #expect(tempResp.ok)
        let tempID = try #require(tempResp.leaseIssued?.leaseID)

        let permResp = daemon1.handle(
            IPCRequestEnvelope(
                method: .issueLease,
                leaseIssue: IPCLeaseIssueRequest(
                    keys: ["GEMINI_API_KEY"],
                    allowedActions: [
                        .exec(binaryPaths: ["/bin/sh"], allowShell: true),
                        .httpProxy(domains: ["api.example.com"], methods: ["GET"], pathPrefixes: []),
                    ],
                    reason: "Standing agent lease",
                    permanent: true
                )
            ),
            peer: peer
        )
        #expect(permResp.ok)
        let permID = try #require(permResp.leaseIssued?.leaseID)

        // Inspect persisted file on disk: 0600 permissions, encrypted envelope, zero plaintext secrets or key names.
        let attrs = try FileManager.default.attributesOfItem(atPath: leaseFile.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)
        let onDiskText = try String(contentsOf: leaseFile, encoding: .utf8)
        #expect(onDiskText.contains("AES-256-GCM"))
        #expect(!onDiskText.contains(secret))
        #expect(!onDiskText.contains("GEMINI_API_KEY"))

        // Locking daemon revokes temporary lease but preserves permanent standing lease.
        daemon1.setUnlocked(false)
        #expect(registry1.lease(id: tempID)?.revokedAt != nil)
        #expect(registry1.lease(id: permID)?.revokedAt == nil)
        #expect(registry1.activeCount() == 1)

        // Simulate full KCSecretMac restart: brand-new registry and daemon reading from the same encrypted store.
        let vault2 = EncryptedVaultStore(vaultURL: vaultFile, masterKeyStore: masterKeyStore)
        let registry2 = CapabilityLeaseRegistry(persistence: EncryptedPermanentLeaseStore(fileURL: leaseFile, keyProvider: keyProvider))
        #expect(registry2.persistenceLoadError == nil)
        #expect(registry2.activeCount() == 1)

        let daemon2 = DaemonService(
            store: vault2,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit2.json")),
            localAuthenticator: UnavailableLocalAuth(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: RecordingInteractiveApprover(),
            leaseRegistry: registry2,
            webHTTPClient: EchoMockHTTPClient(),
            initiallyUnlocked: false
        )

        // list_leases returns the reloaded permanent lease metadata with zero plaintext secrets.
        let listResp = daemon2.handle(IPCRequestEnvelope(method: .listLeases), peer: peer)
        #expect(listResp.ok)
        let listed = try #require(listResp.leases)
        #expect(listed.count == 1)
        #expect(listed[0].leaseID == permID)
        #expect(listed[0].permanent == true)
        #expect(listed[0].expiresAt == nil)
        #expect(listed[0].remainingUses == nil)
        #expect(listed[0].keys == ["GEMINI_API_KEY"])

        // Exec and HTTP work seamlessly after restart with secret redaction intact.
        let execResp = daemon2.handle(
            IPCRequestEnvelope(
                method: .execWithLease,
                execWithLease: IPCExecWithLeaseRequest(
                    leaseID: permID,
                    envBindings: [IPCEnvBinding(envVar: "GEMINI_API_KEY", keyName: "GEMINI_API_KEY")],
                    command: "/bin/sh",
                    arguments: ["-c", "echo $GEMINI_API_KEY"]
                )
            ),
            peer: peer
        )
        #expect(execResp.ok)
        #expect(execResp.execResult?.redactedStdout.contains("[REDACTED]") == true)
        #expect(execResp.execResult?.redactedStdout.contains(secret) == false)

        let httpResp = daemon2.handle(
            IPCRequestEnvelope(
                method: .httpWithLease,
                httpWithLease: IPCHTTPWithLeaseRequest(
                    leaseID: permID,
                    keyName: "GEMINI_API_KEY",
                    domain: "api.example.com",
                    method: "GET",
                    url: "https://api.example.com/v1/test"
                )
            ),
            peer: peer
        )
        #expect(httpResp.ok)
        #expect(httpResp.httpResult?.redactedBody.contains("[REDACTED]") == true)
        #expect(httpResp.httpResult?.redactedBody.contains(secret) == false)

        // Tampering with persisted file causes fail-closed reload (0 leases loaded).
        let backupData = try Data(contentsOf: leaseFile)
        var tamperedJSON = try #require(JSONSerialization.jsonObject(with: backupData) as? [String: Any])
        let origB64 = try #require(tamperedJSON["sealedPayloadBase64"] as? String)
        var rawCipher = try #require(Data(base64Encoded: origB64))
        rawCipher[rawCipher.count - 1] ^= 0xFF
        tamperedJSON["sealedPayloadBase64"] = rawCipher.base64EncodedString()
        let tamperedData = try JSONSerialization.data(withJSONObject: tamperedJSON)
        try tamperedData.write(to: leaseFile, options: [.atomic])

        let tamperedRegistry = CapabilityLeaseRegistry(
            persistence: EncryptedPermanentLeaseStore(fileURL: leaseFile, keyProvider: keyProvider)
        )
        #expect(tamperedRegistry.persistenceLoadError != nil)
        #expect(tamperedRegistry.activeCount() == 0)

        // Restore valid file and test revocation persistence.
        try backupData.write(to: leaseFile, options: [.atomic])
        let revokeResp = daemon2.handle(
            IPCRequestEnvelope(method: .revokeLease, leaseRevoke: IPCLeaseRevokeRequest(leaseID: permID)),
            peer: peer
        )
        #expect(revokeResp.ok)
        #expect(registry2.activeCount() == 0)

        // Immediate denial after revoke.
        let postRevokeExec = daemon2.handle(
            IPCRequestEnvelope(
                method: .execWithLease,
                execWithLease: IPCExecWithLeaseRequest(
                    leaseID: permID,
                    envBindings: [IPCEnvBinding(envVar: "GEMINI_API_KEY", keyName: "GEMINI_API_KEY")],
                    command: "/bin/sh",
                    arguments: ["-c", "echo hi"]
                )
            ),
            peer: peer
        )
        #expect(!postRevokeExec.ok)
        #expect(postRevokeExec.error?.error == AgentErrorCode.leaseRevoked)

        // Reload after revocation stays empty.
        let registry3 = CapabilityLeaseRegistry(
            persistence: EncryptedPermanentLeaseStore(fileURL: leaseFile, keyProvider: keyProvider)
        )
        #expect(registry3.persistenceLoadError == nil)
        #expect(registry3.activeCount() == 0)
    }

    // MARK: - 5. Cross-Caller Owner Revocation & MCP Permanent Lease

    @Test("Revoking another caller's permanent lease requires .strict owner approval; MCP request_lease supports permanent=true")
    func crossCallerOwnerRevokeAndMCPPermanentLease() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let secret = "gm_mcp_permanent_secret_777"
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(title: "Gemini", envKey: "GEMINI_API_KEY", secret: secret)

        let approver = RecordingInteractiveApprover()
        let leaseStore = EncryptedPermanentLeaseStore(
            fileURL: dir.appendingPathComponent("permanent-leases.v2.json"),
            keyProvider: InMemoryPermanentLeaseKeyProvider()
        )
        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            localAuthenticator: UnavailableLocalAuth(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: approver,
            leaseRegistry: CapabilityLeaseRegistry(persistence: leaseStore),
            initiallyUnlocked: true
        )

        let socketURL = dir.appendingPathComponent("ipc.sock")
        let server = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            daemon.handle(req, peer: peer)
        }
        try server.start()
        defer { server.stop() }

        let mcp = ZeroPlaintextMCPServer(ipcClient: UnixSocketIPCClient(socketURL: socketURL, timeoutSeconds: 5))
        let mcpResp = try #require(mcp.handleJSONRPCObject([
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": [
                "name": "request_lease",
                "arguments": [
                    "keys": ["GEMINI_API_KEY"],
                    "allowedActions": [["type": "exec", "binaryPaths": ["/bin/sh"], "allowShell": true]],
                    "permanent": true,
                    "reason": "MCP standing lease",
                ],
            ],
        ]))
        let result = try #require(mcpResp["result"] as? [String: Any])
        #expect(result["isError"] as? Bool != true)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(!text.contains(secret))
        let json = try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        #expect(json["permanent"] as? Bool == true)
        #expect(json["expiresAt"] is NSNull)
        #expect(json["remainingUses"] is NSNull)
        let leaseIDStr = try #require(json["leaseID"] as? String)
        let leaseID = try #require(UUID(uuidString: leaseIDStr))

        // Different caller attempting revoke is denied when owner denies .strict prompt.
        let otherPeer = makePeer(executablePath: "/usr/bin/other-terminal")
        approver.decision = .denied(reason: "Not authorized")
        let deniedRevoke = daemon.handle(
            IPCRequestEnvelope(method: .revokeLease, leaseRevoke: IPCLeaseRevokeRequest(leaseID: leaseID)),
            peer: otherPeer
        )
        #expect(!deniedRevoke.ok)
        #expect(daemon.leaseRegistry.activeCount() == 1)

        // When owner explicitly approves .strict prompt, cross-caller revoke succeeds.
        approver.decision = .approved(method: .localBiometrics, cacheEligible: false, grantedAt: Date(), deviceName: "Test Mac")
        let approvedRevoke = daemon.handle(
            IPCRequestEnvelope(method: .revokeLease, leaseRevoke: IPCLeaseRevokeRequest(leaseID: leaseID)),
            peer: otherPeer
        )
        #expect(approvedRevoke.ok)
        #expect(daemon.leaseRegistry.activeCount() == 0)

        // CLI AppRunner end-to-end: issue --permanent, list, and revoke over Unix socket IPC.
        final class CapturingCLIOutput: CLIOutput {
            var stdout: [String] = []
            var stderr: [String] = []
            func writeStdout(_ line: String) { stdout.append(line) }
            func writeStderr(_ line: String) { stderr.append(line) }
        }
        let cliOut = CapturingCLIOutput()
        let runner = AppRunner(
            store: vault,
            output: cliOut,
            daemonClient: UnixSocketIPCClient(socketURL: socketURL, timeoutSeconds: 5)
        )
        let issueCode = runner.run(arguments: [
            "lease", "issue",
            "--keys", "GEMINI_API_KEY",
            "--exec", "/usr/local/bin/gemini-api",
            "--permanent",
            "--reason", "CLI standing lease",
            "--json",
        ])
        #expect(issueCode == 0)
        let issueLine = try #require(cliOut.stdout.last)
        let issueJSON = try #require(JSONSerialization.jsonObject(with: Data(issueLine.utf8)) as? [String: Any])
        #expect(issueJSON["ok"] as? Bool == true)
        #expect(issueJSON["permanent"] as? Bool == true)
        #expect(issueJSON["expires_at"] is NSNull)
        #expect(issueJSON["remaining_uses"] is NSNull)
        let cliLeaseID = try #require(issueJSON["lease_id"] as? String)

        let listCode = runner.run(arguments: ["lease", "list", "--json"])
        #expect(listCode == 0)
        let listLine = try #require(cliOut.stdout.last)
        let listJSON = try #require(JSONSerialization.jsonObject(with: Data(listLine.utf8)) as? [String: Any])
        #expect(listJSON["ok"] as? Bool == true)
        #expect(listJSON["count"] as? Int == 1)
        #expect(!listLine.contains(secret))

        let revokeCode = runner.run(arguments: ["lease", "revoke", cliLeaseID, "--json"])
        #expect(revokeCode == 0)
        #expect(daemon.leaseRegistry.activeCount() == 0)
    }
}

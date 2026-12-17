import CryptoKit
import Foundation
import KcSecretDomain

/// Process ancestor entry gathered via `proc_pidinfo(PROC_PIDTBSDINFO)` + `proc_pidpath`.
public struct ProcessLineageEntry: Codable, Equatable, Sendable {
    public let pid: Int32
    public let ppid: UInt32
    public let uid: UInt32
    public let comm: String
    public let executablePath: String

    public init(pid: Int32, ppid: UInt32, uid: UInt32, comm: String, executablePath: String) {
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.comm = comm
        self.executablePath = executablePath
    }
}

/// JSON-RPC message types for CLI <-> KCSecretMac Unix Domain Socket IPC bridge.
/// Raw secrets NEVER cross this IPC boundary.
public enum IPCMethod: String, Codable, Equatable, Sendable {
    case ping
    case status
    case listKeys = "list_keys"
    case keyStatus = "key_status"
    case requestSecretEntry = "request_secret_entry"
    // Broker-internal secret execution & capability leases (zero plaintext across IPC)
    case runWithBroker = "run_with_broker"
    case webLoginWithBroker = "web_login_with_broker"
    case webRequestWithBroker = "web_request_with_broker"
    case issueLease = "issue_lease"
    case listLeases = "list_leases"
    case delegateLease = "delegate_lease"
    case revokeLease = "revoke_lease"
    case execWithLease = "exec_with_lease"
    case httpWithLease = "http_with_lease"
    case createSealedDrop = "create_sealed_drop"
    case bridgeKeychain = "bridge_keychain"
    case startRemoteWebSession = "start_remote_web_session"
    // Non-secret action authorization (mac-pilot UI automation / agent tools): zero keys, zero plaintext.
    case authorizeAction = "authorize_action"
    case consumeAction = "consume_action"
    case revokeAllLeases = "revoke_all_leases"
    /// Lists paired approver devices (ID, name, public-key fingerprint) so an opted-in caller can pin one.
    case listApproverDevices = "list_approver_devices"
    // Broker-executed privileged host permission gates (closed typed enum, .strict remote approval, zeroized sudo)
    case listHostGates = "list_host_gates"
    case requestHostGate = "request_host_gate"
}

public enum CapabilityActionKind: Codable, Equatable, Sendable {
    case exec(binaryPaths: [String], allowShell: Bool)
    case httpProxy(domains: [String], methods: [String], pathPrefixes: [String])
    case webLogin(domains: [String])
    case webRequest(domains: [String])
    /// Non-secret: authorizes UI automation of specific macOS apps (bundle IDs) for specific operations,
    /// optionally bound to a canonical parameters digest. A bound digest MUST be presented on consume.
    case uiApp(bundleIDs: [String], operations: [String], parametersDigest: String? = nil)
    /// Non-secret: authorizes agent tool execution for specific operations, optionally bound to a canonical
    /// parameters digest. A bound digest MUST be presented on consume.
    case agentTool(tools: [String], operations: [String] = [], parametersDigest: String? = nil)

    /// True when the action never releases vault secret material.
    public var isNonSecret: Bool {
        switch self {
        case .uiApp, .agentTool: return true
        case .exec, .httpProxy, .webLogin, .webRequest: return false
        }
    }

    public var summaryDescription: String {
        switch self {
        case let .exec(binaryPaths, allowShell):
            let bins = binaryPaths.isEmpty ? "*" : binaryPaths.joined(separator: ",")
            return "exec(\(bins),shell=\(allowShell))"
        case let .httpProxy(domains, methods, pathPrefixes):
            let d = domains.joined(separator: ",")
            let m = methods.isEmpty ? "*" : methods.joined(separator: ",")
            let p = pathPrefixes.isEmpty ? "/*" : pathPrefixes.joined(separator: ",")
            return "http(\(d),methods=\(m),paths=\(p))"
        case let .webLogin(domains):
            return "web_login(\(domains.joined(separator: ",")))"
        case let .webRequest(domains):
            return "web_request(\(domains.joined(separator: ",")))"
        case let .uiApp(bundleIDs, operations, parametersDigest):
            let b = bundleIDs.joined(separator: ",")
            let o = operations.isEmpty ? "*" : operations.joined(separator: ",")
            let d = parametersDigest.map { String($0.prefix(12)) }
            return "ui_app(\(b),ops=\(o)" + (d.map { ",params=\($0)" } ?? "") + ")"
        case let .agentTool(tools, operations, parametersDigest):
            let t = tools.joined(separator: ",")
            let o = operations.isEmpty ? "" : ",ops=\(operations.joined(separator: ","))"
            let d = parametersDigest.map { String($0.prefix(12)) } ?? "*"
            return "agent_tool(\(t)\(o),params=\(d))"
        }
    }
}

public struct IPCEnvBinding: Codable, Equatable, Sendable {
    public let envVar: String
    public let keyName: String
    public init(envVar: String, keyName: String) {
        self.envVar = envVar
        self.keyName = keyName
    }
}

public struct IPCFDBinding: Codable, Equatable, Sendable {
    public let envVar: String
    public let keyName: String
    public init(envVar: String, keyName: String) {
        self.envVar = envVar
        self.keyName = keyName
    }
}

/// Executes `kc-secret run` directly inside the broker daemon so raw secret bytes NEVER leave `KCSecretMac`.
public struct IPCBrokerRunRequest: Codable, Equatable, Sendable {
    public let envBindings: [IPCEnvBinding]
    public let fdBindings: [IPCFDBinding]
    public let stdinKey: String?
    public let command: String
    public let arguments: [String]
    public let workingDirectory: String?
    public let reason: String?
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool

    public init(
        envBindings: [IPCEnvBinding] = [],
        fdBindings: [IPCFDBinding] = [],
        stdinKey: String? = nil,
        command: String,
        arguments: [String] = [],
        workingDirectory: String? = nil,
        reason: String? = nil,
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false
    ) {
        self.envBindings = envBindings
        self.fdBindings = fdBindings
        self.stdinKey = stdinKey
        self.command = command
        self.arguments = arguments
        self.workingDirectory = workingDirectory
        self.reason = reason
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
    }
}

public struct IPCExecWithLeaseResult: Codable, Equatable, Sendable {
    public let childExitCode: Int32
    public let redactedStdout: String
    public let redactedStderr: String
    public let approvedBy: ApprovalAuthMethod?
    public let deviceName: String?

    public init(
        childExitCode: Int32,
        redactedStdout: String = "",
        redactedStderr: String = "",
        approvedBy: ApprovalAuthMethod? = nil,
        deviceName: String? = nil
    ) {
        self.childExitCode = childExitCode
        self.redactedStdout = redactedStdout
        self.redactedStderr = redactedStderr
        self.approvedBy = approvedBy
        self.deviceName = deviceName
    }
}

public struct IPCLeaseIssueRequest: Codable, Equatable, Sendable {
    public let keys: [String]
    public let allowedActions: [CapabilityActionKind]
    public let maxUses: Int
    public let ttlSeconds: Int
    public let maxDepth: Int
    public let recipientDigest: String?
    public let reason: String?
    public let workingDirectory: String?
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool
    public let permanent: Bool

    enum CodingKeys: String, CodingKey {
        case keys
        case allowedActions
        case maxUses
        case ttlSeconds
        case maxDepth
        case recipientDigest
        case reason
        case workingDirectory
        case allowRemoteUnlock
        case preferRemoteUnlock
        case permanent
    }

    public init(
        keys: [String],
        allowedActions: [CapabilityActionKind],
        maxUses: Int = 1,
        ttlSeconds: Int = 300,
        maxDepth: Int = 0,
        recipientDigest: String? = nil,
        reason: String? = nil,
        workingDirectory: String? = nil,
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false,
        permanent: Bool = false
    ) {
        self.keys = keys
        self.allowedActions = allowedActions
        self.maxUses = maxUses
        self.ttlSeconds = ttlSeconds
        self.maxDepth = maxDepth
        self.recipientDigest = recipientDigest
        self.reason = reason
        self.workingDirectory = workingDirectory
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
        self.permanent = permanent
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.keys = try c.decode([String].self, forKey: .keys)
        self.allowedActions = try c.decode([CapabilityActionKind].self, forKey: .allowedActions)
        self.maxUses = try c.decodeIfPresent(Int.self, forKey: .maxUses) ?? 1
        self.ttlSeconds = try c.decodeIfPresent(Int.self, forKey: .ttlSeconds) ?? 300
        self.maxDepth = try c.decodeIfPresent(Int.self, forKey: .maxDepth) ?? 0
        self.recipientDigest = try c.decodeIfPresent(String.self, forKey: .recipientDigest)
        self.reason = try c.decodeIfPresent(String.self, forKey: .reason)
        self.workingDirectory = try c.decodeIfPresent(String.self, forKey: .workingDirectory)
        self.allowRemoteUnlock = try c.decodeIfPresent(Bool.self, forKey: .allowRemoteUnlock) ?? true
        self.preferRemoteUnlock = try c.decodeIfPresent(Bool.self, forKey: .preferRemoteUnlock) ?? false
        self.permanent = try c.decodeIfPresent(Bool.self, forKey: .permanent) ?? false
    }
}

public struct IPCLeaseIssuedResult: Codable, Equatable, Sendable {
    public let leaseID: UUID
    public let expiresAt: Date?
    public let remainingUses: Int?
    public let permanent: Bool
    public let maxDepth: Int
    public let depth: Int
    public let scopeSummary: String
    public let approvedBy: ApprovalAuthMethod
    public let deviceName: String?

    enum CodingKeys: String, CodingKey {
        case leaseID
        case expiresAt
        case remainingUses
        case permanent
        case maxDepth
        case depth
        case scopeSummary
        case approvedBy
        case deviceName
    }

    public init(
        leaseID: UUID,
        expiresAt: Date?,
        remainingUses: Int?,
        permanent: Bool = false,
        maxDepth: Int,
        depth: Int = 0,
        scopeSummary: String,
        approvedBy: ApprovalAuthMethod,
        deviceName: String? = nil
    ) {
        self.leaseID = leaseID
        self.expiresAt = expiresAt
        self.remainingUses = remainingUses
        self.permanent = permanent
        self.maxDepth = maxDepth
        self.depth = depth
        self.scopeSummary = scopeSummary
        self.approvedBy = approvedBy
        self.deviceName = deviceName
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.leaseID = try c.decode(UUID.self, forKey: .leaseID)
        self.expiresAt = try c.decodeIfPresent(Date.self, forKey: .expiresAt)
        self.remainingUses = try c.decodeIfPresent(Int.self, forKey: .remainingUses)
        self.permanent = try c.decodeIfPresent(Bool.self, forKey: .permanent) ?? false
        self.maxDepth = try c.decode(Int.self, forKey: .maxDepth)
        self.depth = try c.decodeIfPresent(Int.self, forKey: .depth) ?? 0
        self.scopeSummary = try c.decode(String.self, forKey: .scopeSummary)
        self.approvedBy = try c.decode(ApprovalAuthMethod.self, forKey: .approvedBy)
        self.deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName)
    }
}

/// Metadata-only active lease descriptor returned by `list_leases`. Contains ZERO plaintext secrets.
public struct IPCLeaseSummary: Codable, Equatable, Sendable {
    public let leaseID: UUID
    public let keys: [String]
    public let scopeSummary: String
    public let permanent: Bool
    public let createdAt: Date
    public let expiresAt: Date?
    public let remainingUses: Int?
    public let usedCount: Int
    public let depth: Int
    public let maxDepth: Int
    public let callerProcess: String?
    public let reason: String?
    public let holderDigestPrefix: String

    public init(
        leaseID: UUID,
        keys: [String],
        scopeSummary: String,
        permanent: Bool,
        createdAt: Date,
        expiresAt: Date?,
        remainingUses: Int?,
        usedCount: Int,
        depth: Int,
        maxDepth: Int,
        callerProcess: String? = nil,
        reason: String? = nil,
        holderDigestPrefix: String
    ) {
        self.leaseID = leaseID
        self.keys = keys
        self.scopeSummary = scopeSummary
        self.permanent = permanent
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.remainingUses = remainingUses
        self.usedCount = usedCount
        self.depth = depth
        self.maxDepth = maxDepth
        self.callerProcess = callerProcess
        self.reason = reason
        self.holderDigestPrefix = holderDigestPrefix
    }
}

public struct IPCLeaseDelegateRequest: Codable, Equatable, Sendable {
    public let parentLeaseID: UUID
    public let keys: [String]
    public let allowedActions: [CapabilityActionKind]
    public let uses: Int
    public let ttlSeconds: Int?
    public let toHolderDigest: String?

    public init(
        parentLeaseID: UUID,
        keys: [String],
        allowedActions: [CapabilityActionKind],
        uses: Int = 1,
        ttlSeconds: Int? = nil,
        toHolderDigest: String? = nil
    ) {
        self.parentLeaseID = parentLeaseID
        self.keys = keys
        self.allowedActions = allowedActions
        self.uses = uses
        self.ttlSeconds = ttlSeconds
        self.toHolderDigest = toHolderDigest
    }
}

public struct IPCLeaseRevokeRequest: Codable, Equatable, Sendable {
    public let leaseID: UUID
    public init(leaseID: UUID) { self.leaseID = leaseID }
}

public struct IPCExecWithLeaseRequest: Codable, Equatable, Sendable {
    public let leaseID: UUID
    public let envBindings: [IPCEnvBinding]
    public let fdBindings: [IPCFDBinding]
    public let stdinKey: String?
    public let command: String
    public let arguments: [String]
    public let workingDirectory: String?

    public init(
        leaseID: UUID,
        envBindings: [IPCEnvBinding] = [],
        fdBindings: [IPCFDBinding] = [],
        stdinKey: String? = nil,
        command: String,
        arguments: [String] = [],
        workingDirectory: String? = nil
    ) {
        self.leaseID = leaseID
        self.envBindings = envBindings
        self.fdBindings = fdBindings
        self.stdinKey = stdinKey
        self.command = command
        self.arguments = arguments
        self.workingDirectory = workingDirectory
    }
}

public struct IPCHTTPWithLeaseRequest: Codable, Equatable, Sendable {
    public let leaseID: UUID
    public let keyName: String
    public let domain: String
    public let method: String
    public let url: String
    public let injectHeaderName: String?
    public let injectBearerPrefix: Bool
    public let extraHeaders: [String: String]
    public let bodyBase64: String?
    public let allowInsecureLoopback: Bool

    public init(
        leaseID: UUID,
        keyName: String,
        domain: String,
        method: String = "GET",
        url: String,
        injectHeaderName: String? = "Authorization",
        injectBearerPrefix: Bool = true,
        extraHeaders: [String: String] = [:],
        bodyBase64: String? = nil,
        allowInsecureLoopback: Bool = false
    ) {
        self.leaseID = leaseID
        self.keyName = keyName
        self.domain = domain
        self.method = method
        self.url = url
        self.injectHeaderName = injectHeaderName
        self.injectBearerPrefix = injectBearerPrefix
        self.extraHeaders = extraHeaders
        self.bodyBase64 = bodyBase64
        self.allowInsecureLoopback = allowInsecureLoopback
    }
}

public struct IPCHTTPWithLeaseResult: Codable, Equatable, Sendable {
    public let statusCode: Int
    public let finalURL: String
    public let headers: [String: String]
    public let redactedBody: String

    public init(statusCode: Int, finalURL: String, headers: [String: String], redactedBody: String) {
        self.statusCode = statusCode
        self.finalURL = finalURL
        self.headers = headers
        self.redactedBody = redactedBody
    }
}

public struct IPCSealedDropCreateRequest: Codable, Equatable, Sendable {
    public let keyName: String
    public let mode: SealedDropMode
    public let recipientPublicKeyBase64: String?
    public let recipientHint: String?
    public let ttlSeconds: Int
    public let reason: String?
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool

    public init(
        keyName: String,
        mode: SealedDropMode = .externalHumanLink,
        recipientPublicKeyBase64: String? = nil,
        recipientHint: String? = nil,
        ttlSeconds: Int = 300,
        reason: String? = nil,
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false
    ) {
        self.keyName = keyName
        self.mode = mode
        self.recipientPublicKeyBase64 = recipientPublicKeyBase64
        self.recipientHint = recipientHint
        self.ttlSeconds = ttlSeconds
        self.reason = reason
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
    }
}

public struct IPCSealedDropCreateResult: Codable, Equatable, Sendable {
    public let descriptor: SealedDropDescriptor
    public let dropURL: String?
    public let knownPeerEncapsulatedKeyBase64: String?
    public let knownPeerCiphertextBase64: String?
    public let approvedBy: ApprovalAuthMethod
    public let deviceName: String?

    public init(
        descriptor: SealedDropDescriptor,
        dropURL: String? = nil,
        knownPeerEncapsulatedKeyBase64: String? = nil,
        knownPeerCiphertextBase64: String? = nil,
        approvedBy: ApprovalAuthMethod,
        deviceName: String? = nil
    ) {
        self.descriptor = descriptor
        self.dropURL = dropURL
        self.knownPeerEncapsulatedKeyBase64 = knownPeerEncapsulatedKeyBase64
        self.knownPeerCiphertextBase64 = knownPeerCiphertextBase64
        self.approvedBy = approvedBy
        self.deviceName = deviceName
    }
}

public enum IPCBridgeOperation: String, Codable, Equatable, Sendable {
    case list
    case enroll
    case remove
    case syncDrift = "sync_drift"
}

public struct IPCBridgeActionRequest: Codable, Equatable, Sendable {
    public let operation: IPCBridgeOperation
    public let vaultKeyName: String?
    public let service: String?
    public let account: String?
    public let itemClass: String?

    public init(
        operation: IPCBridgeOperation,
        vaultKeyName: String? = nil,
        service: String? = nil,
        account: String? = nil,
        itemClass: String? = nil
    ) {
        self.operation = operation
        self.vaultKeyName = vaultKeyName
        self.service = service
        self.account = account
        self.itemClass = itemClass
    }
}

public struct IPCBridgedItemView: Codable, Equatable, Sendable {
    public let id: UUID
    public let vaultKeyName: String
    public let service: String
    public let account: String
    public let itemClass: String
    public let lastObservedModifiedAt: Date?
    public let mirroredAt: Date
    public let driftDetected: Bool

    public init(
        id: UUID,
        vaultKeyName: String,
        service: String,
        account: String,
        itemClass: String,
        lastObservedModifiedAt: Date?,
        mirroredAt: Date,
        driftDetected: Bool
    ) {
        self.id = id
        self.vaultKeyName = vaultKeyName
        self.service = service
        self.account = account
        self.itemClass = itemClass
        self.lastObservedModifiedAt = lastObservedModifiedAt
        self.mirroredAt = mirroredAt
        self.driftDetected = driftDetected
    }
}

public struct IPCBridgeActionResult: Codable, Equatable, Sendable {
    public let items: [IPCBridgedItemView]
    public let syncedCount: Int
    public let driftCount: Int

    public init(items: [IPCBridgedItemView], syncedCount: Int = 0, driftCount: Int = 0) {
        self.items = items
        self.syncedCount = syncedCount
        self.driftCount = driftCount
    }
}

public struct IPCRemoteWebStartRequest: Codable, Equatable, Sendable {
    public let keyName: String
    public let reason: String?
    public let ttlSeconds: Int?
    public let oneTime: Bool
    public let domain: String?
    public let username: String?
    public let waitForCompletion: Bool
    public let timeoutSeconds: Int

    public init(
        keyName: String,
        reason: String? = nil,
        ttlSeconds: Int? = nil,
        oneTime: Bool = false,
        domain: String? = nil,
        username: String? = nil,
        waitForCompletion: Bool = true,
        timeoutSeconds: Int = 180
    ) {
        self.keyName = keyName
        self.reason = reason
        self.ttlSeconds = ttlSeconds
        self.oneTime = oneTime
        self.domain = domain
        self.username = username
        self.waitForCompletion = waitForCompletion
        self.timeoutSeconds = timeoutSeconds
    }
}

public struct IPCRemoteWebStartResult: Codable, Equatable, Sendable {
    public let url: String
    public let rpID: String
    public let expiresAt: Date
    public let completed: Bool
    public let maskedPreview: String?
    public let byteCount: Int?
    public let verifiedBy: ApprovalAuthMethod?

    public init(
        url: String,
        rpID: String,
        expiresAt: Date,
        completed: Bool,
        maskedPreview: String? = nil,
        byteCount: Int? = nil,
        verifiedBy: ApprovalAuthMethod? = nil
    ) {
        self.url = url
        self.rpID = rpID
        self.expiresAt = expiresAt
        self.completed = completed
        self.maskedPreview = maskedPreview
        self.byteCount = byteCount
        self.verifiedBy = verifiedBy
    }
}

// MARK: - Non-secret action authorization (authorize_action / consume_action / revoke_all_leases)

public enum IPCActionKind: String, Codable, Equatable, Sendable {
    case macUIApp = "mac_ui_app"
    case agentTool = "agent_tool"
}

public struct IPCAuthorizeActionRequest: Codable, Equatable, Sendable {
    public let kind: IPCActionKind
    /// Bundle ID (`mac_ui_app`) or tool name (`agent_tool`).
    public let subject: String
    /// e.g. `observe_and_act`, `exec_tool`.
    public let operation: String
    public let summary: String
    /// Hex SHA-256 of the canonical parameters / input.
    public let parametersDigest: String
    public let onBehalfOf: String?
    public let requestedTTLSeconds: Int
    public let requestedMaxUses: Int
    /// `"standard"` | `"strict"`.
    public let risk: String
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool
    /// When set, only this paired device may answer, devices discovered while the request is open are ignored,
    /// and the request must go to the remote channel. Absent on the wire for older callers.
    public let requiredApproverDeviceID: UUID?
    /// Design Studio pairing consent only: hex salt and hex SHA-256 commitment to the confirmation number the
    /// requester shows. They stay on this Mac (never relayed); the approver types the number, it travels
    /// E2EE-sealed to the daemon, and the daemon compares it here. Absent for every other caller.
    public let confirmationSalt: String?
    public let confirmationCommitment: String?

    public var effectiveTTLSeconds: Int {
        max(1, min(requestedTTLSeconds, kind == .macUIApp ? 1800 : 300))
    }

    public var effectiveMaxUses: Int {
        risk == "strict" ? 1 : min(max(1, requestedMaxUses), 100)
    }

    /// This exact encoding is part of the signed approval digest on existing Macs.
    public var leaseScopeDigest: String {
        let target = subject.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let verb = operation.trimmingCharacters(in: .whitespacesAndNewlines)
        let digest = parametersDigest.trimmingCharacters(in: .whitespacesAndNewlines)
        let material = "\(kind.rawValue)|\(target)|\(verb)|\(digest)|ttl=\(effectiveTTLSeconds)|uses=\(effectiveMaxUses)|risk=\(risk)"
        return SHA256.hash(data: Data(material.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public init(
        kind: IPCActionKind,
        subject: String,
        operation: String,
        summary: String,
        parametersDigest: String,
        onBehalfOf: String? = nil,
        requestedTTLSeconds: Int,
        requestedMaxUses: Int,
        risk: String = "standard",
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false,
        requiredApproverDeviceID: UUID? = nil,
        confirmationSalt: String? = nil,
        confirmationCommitment: String? = nil
    ) {
        self.requiredApproverDeviceID = requiredApproverDeviceID
        self.confirmationSalt = confirmationSalt
        self.confirmationCommitment = confirmationCommitment
        self.kind = kind
        self.subject = subject
        self.operation = operation
        self.summary = summary
        self.parametersDigest = parametersDigest
        self.onBehalfOf = onBehalfOf
        self.requestedTTLSeconds = requestedTTLSeconds
        self.requestedMaxUses = requestedMaxUses
        self.risk = risk
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
    }
}

public struct IPCActionAuthorizedResult: Codable, Equatable, Sendable {
    public let leaseId: UUID
    public let kind: IPCActionKind
    public let subject: String
    public let operation: String
    public let parametersDigest: String
    public let expiresAt: Date
    public let remainingUses: Int
    public let authMethod: String
    public let approvedByDevice: String?
    /// Set when the request named a required approver: the device that signed and the SHA-256 (hex) of its
    /// public key (X9.63), so the caller can compare both against the device it pinned.
    public let approvedByDeviceID: UUID?
    public let approvedByDeviceKeySHA256: String?

    public init(
        leaseId: UUID,
        kind: IPCActionKind,
        subject: String,
        operation: String,
        parametersDigest: String,
        expiresAt: Date,
        remainingUses: Int,
        authMethod: String,
        approvedByDevice: String? = nil,
        approvedByDeviceID: UUID? = nil,
        approvedByDeviceKeySHA256: String? = nil
    ) {
        self.approvedByDeviceID = approvedByDeviceID
        self.approvedByDeviceKeySHA256 = approvedByDeviceKeySHA256
        self.leaseId = leaseId
        self.kind = kind
        self.subject = subject
        self.operation = operation
        self.parametersDigest = parametersDigest
        self.expiresAt = expiresAt
        self.remainingUses = remainingUses
        self.authMethod = authMethod
        self.approvedByDevice = approvedByDevice
    }
}

/// A paired approver device as `list_approver_devices` reports it. No key material beyond the public-key hash.
public struct IPCApproverDevice: Codable, Equatable, Sendable {
    public let deviceID: UUID
    public let deviceName: String
    /// Hex SHA-256 of the device's X9.63 public signing key.
    public let keySHA256: String

    public init(deviceID: UUID, deviceName: String, keySHA256: String) {
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.keySHA256 = keySHA256
    }
}

public struct IPCConsumeActionRequest: Codable, Equatable, Sendable {
    public let leaseId: UUID
    public let kind: IPCActionKind
    public let subject: String
    public let operation: String
    public let parametersDigest: String?

    public init(
        leaseId: UUID,
        kind: IPCActionKind,
        subject: String,
        operation: String,
        parametersDigest: String? = nil
    ) {
        self.leaseId = leaseId
        self.kind = kind
        self.subject = subject
        self.operation = operation
        self.parametersDigest = parametersDigest
    }
}

public struct IPCActionConsumedResult: Codable, Equatable, Sendable {
    public let leaseId: UUID
    public let remainingUses: Int
    public let expiresAt: Date

    public init(leaseId: UUID, remainingUses: Int, expiresAt: Date) {
        self.leaseId = leaseId
        self.remainingUses = remainingUses
        self.expiresAt = expiresAt
    }
}

public struct IPCRevokeAllLeasesRequest: Codable, Equatable, Sendable {
    public let reason: String?
    public let uiOnly: Bool

    public init(reason: String? = nil, uiOnly: Bool = false) {
        self.reason = reason
        self.uiOnly = uiOnly
    }
}

public struct IPCRevokeAllLeasesResult: Codable, Equatable, Sendable {
    public let revokedCount: Int
    public let sessionCacheInvalidated: Bool

    public init(revokedCount: Int, sessionCacheInvalidated: Bool) {
        self.revokedCount = revokedCount
        self.sessionCacheInvalidated = sessionCacheInvalidated
    }
}

public struct IPCKeyStatusRequest: Codable, Equatable, Sendable {
    public let keyName: String

    public init(keyName: String) {
        self.keyName = keyName
    }
}

public struct IPCSecretEntryRequest: Codable, Equatable, Sendable {
    public let keyName: String
    public let reason: String?
    public let ttlSeconds: Int?
    public let oneTime: Bool
    public let domain: String?
    public let username: String?
    public let preferRemote: Bool

    enum CodingKeys: String, CodingKey {
        case keyName
        case reason
        case ttlSeconds
        case oneTime
        case domain
        case username
        case preferRemote
    }

    public init(
        keyName: String,
        reason: String? = nil,
        ttlSeconds: Int? = nil,
        oneTime: Bool = false,
        domain: String? = nil,
        username: String? = nil,
        preferRemote: Bool = false
    ) {
        self.keyName = keyName
        self.reason = reason
        self.ttlSeconds = ttlSeconds
        self.oneTime = oneTime
        self.domain = domain
        self.username = username
        self.preferRemote = preferRemote
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.keyName = try c.decode(String.self, forKey: .keyName)
        self.reason = try c.decodeIfPresent(String.self, forKey: .reason)
        self.ttlSeconds = try c.decodeIfPresent(Int.self, forKey: .ttlSeconds)
        self.oneTime = try c.decodeIfPresent(Bool.self, forKey: .oneTime) ?? false
        self.domain = try c.decodeIfPresent(String.self, forKey: .domain)
        self.username = try c.decodeIfPresent(String.self, forKey: .username)
        self.preferRemote = try c.decodeIfPresent(Bool.self, forKey: .preferRemote) ?? false
    }
}

public struct IPCDaemonStatus: Codable, Equatable, Sendable {
    public let version: String
    public let vaultRecordCount: Int
    public let isUnlocked: Bool
    public let remoteUnlockAvailable: Bool
    public let remoteSystemPasswordFallbackEnabled: Bool
    public let allowWatchHighRiskApprovals: Bool
    public let cloudKitSyncEnabled: Bool
    public let activeLeaseCount: Int
    public let swiftailState: String
    public let swiftailFQDN: String?
    public let remoteWebBaseURL: String?

    public init(
        version: String = "3.0.0",
        vaultRecordCount: Int,
        isUnlocked: Bool = false,
        remoteUnlockAvailable: Bool,
        remoteSystemPasswordFallbackEnabled: Bool,
        allowWatchHighRiskApprovals: Bool = false,
        cloudKitSyncEnabled: Bool = false,
        activeLeaseCount: Int = 0,
        swiftailState: String = "stopped",
        swiftailFQDN: String? = nil,
        remoteWebBaseURL: String? = nil
    ) {
        self.version = version
        self.vaultRecordCount = vaultRecordCount
        self.isUnlocked = isUnlocked
        self.remoteUnlockAvailable = remoteUnlockAvailable
        self.remoteSystemPasswordFallbackEnabled = remoteSystemPasswordFallbackEnabled
        self.allowWatchHighRiskApprovals = allowWatchHighRiskApprovals
        self.cloudKitSyncEnabled = cloudKitSyncEnabled
        self.activeLeaseCount = activeLeaseCount
        self.swiftailState = swiftailState
        self.swiftailFQDN = swiftailFQDN
        self.remoteWebBaseURL = remoteWebBaseURL
    }
}

public struct IPCKeyMetadataItem: Codable, Equatable, Sendable {
    public let name: String
    public let domain: String?
    public let username: String?
    public let maskedPreview: String?
    public let byteCount: Int?
    public let modifiedAt: Date?
    public let policy: SecretPolicy
    public let tags: [String]

    public init(
        name: String,
        domain: String? = nil,
        username: String? = nil,
        maskedPreview: String? = nil,
        byteCount: Int? = nil,
        modifiedAt: Date? = nil,
        policy: SecretPolicy = .persistent,
        tags: [String] = []
    ) {
        self.name = name
        self.domain = domain
        self.username = username
        self.maskedPreview = maskedPreview
        self.byteCount = byteCount
        self.modifiedAt = modifiedAt
        self.policy = policy
        self.tags = tags
    }

    public init(from metadata: SecretMetadata) {
        self.name = metadata.name
        self.domain = metadata.domain
        self.username = metadata.username
        self.maskedPreview = metadata.maskedPreview
        self.byteCount = metadata.byteCount
        self.modifiedAt = metadata.modifiedAt
        self.policy = metadata.policy
        self.tags = metadata.tags
    }

    public func toSecretMetadata() -> SecretMetadata {
        SecretMetadata(
            name: name,
            byteCount: byteCount,
            modifiedAt: modifiedAt,
            policy: policy,
            domain: domain,
            username: username,
            tags: tags,
            maskedPreview: maskedPreview
        )
    }
}

public struct IPCSecretEntryResult: Codable, Equatable, Sendable {
    public let keyName: String
    public let maskedPreview: String
    public let byteCount: Int
    public let policy: SecretPolicy

    public init(
        keyName: String,
        maskedPreview: String,
        byteCount: Int,
        policy: SecretPolicy
    ) {
        self.keyName = keyName
        self.maskedPreview = maskedPreview
        self.byteCount = byteCount
        self.policy = policy
    }
}

public struct IPCHostGateRequest: Codable, Equatable, Sendable {
    public let action: HostGateAction
    public let reason: String?
    public let workingDirectory: String?
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool
    public let timeoutSeconds: Int
    public let adminSecretKeyName: String?

    enum CodingKeys: String, CodingKey {
        case action
        case reason
        case workingDirectory
        case allowRemoteUnlock
        case preferRemoteUnlock
        case timeoutSeconds
        case adminSecretKeyName
    }

    public init(
        action: HostGateAction,
        reason: String? = nil,
        workingDirectory: String? = nil,
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false,
        timeoutSeconds: Int = 95,
        adminSecretKeyName: String? = nil
    ) {
        self.action = action
        self.reason = reason
        self.workingDirectory = workingDirectory
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
        self.timeoutSeconds = timeoutSeconds
        self.adminSecretKeyName = adminSecretKeyName
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.action = try c.decode(HostGateAction.self, forKey: .action)
        self.reason = try c.decodeIfPresent(String.self, forKey: .reason)
        self.workingDirectory = try c.decodeIfPresent(String.self, forKey: .workingDirectory)
        self.allowRemoteUnlock = try c.decodeIfPresent(Bool.self, forKey: .allowRemoteUnlock) ?? true
        self.preferRemoteUnlock = try c.decodeIfPresent(Bool.self, forKey: .preferRemoteUnlock) ?? false
        self.timeoutSeconds = try c.decodeIfPresent(Int.self, forKey: .timeoutSeconds) ?? 95
        self.adminSecretKeyName = try c.decodeIfPresent(String.self, forKey: .adminSecretKeyName)
    }
}

public struct IPCHostGateListResult: Codable, Equatable, Sendable {
    public let status: HostGateStatus
    public let pendingGates: [PendingHostGateInfo]

    public init(status: HostGateStatus, pendingGates: [PendingHostGateInfo]) {
        self.status = status
        self.pendingGates = pendingGates
    }
}

public struct IPCHostGateResult: Codable, Equatable, Sendable {
    public let action: HostGateAction
    public let alreadySatisfied: Bool
    public let executed: Bool
    public let verified: Bool
    public let beforeStatus: HostGateStatus
    public let afterStatus: HostGateStatus
    public let approvedBy: ApprovalAuthMethod?
    public let deviceName: String?
    public let redactedOutput: String

    public init(
        action: HostGateAction,
        alreadySatisfied: Bool,
        executed: Bool,
        verified: Bool,
        beforeStatus: HostGateStatus,
        afterStatus: HostGateStatus,
        approvedBy: ApprovalAuthMethod? = nil,
        deviceName: String? = nil,
        redactedOutput: String = ""
    ) {
        self.action = action
        self.alreadySatisfied = alreadySatisfied
        self.executed = executed
        self.verified = verified
        self.beforeStatus = beforeStatus
        self.afterStatus = afterStatus
        self.approvedBy = approvedBy
        self.deviceName = deviceName
        self.redactedOutput = redactedOutput
    }
}

/// Wire request envelope sent from `kc-secret` CLI / MCP to `KCSecretMac` over the local Unix Domain Socket.
public struct IPCRequestEnvelope: Codable, Equatable, Sendable {
    public let id: UUID
    public let method: IPCMethod
    public let keyStatus: IPCKeyStatusRequest?
    public let secretEntry: IPCSecretEntryRequest?
    public let brokerRun: IPCBrokerRunRequest?
    public let leaseIssue: IPCLeaseIssueRequest?
    public let leaseDelegate: IPCLeaseDelegateRequest?
    public let leaseRevoke: IPCLeaseRevokeRequest?
    public let execWithLease: IPCExecWithLeaseRequest?
    public let httpWithLease: IPCHTTPWithLeaseRequest?
    public let sealedDropCreate: IPCSealedDropCreateRequest?
    public let bridgeAction: IPCBridgeActionRequest?
    public let remoteWebStart: IPCRemoteWebStartRequest?
    public let authorizeAction: IPCAuthorizeActionRequest?
    public let consumeAction: IPCConsumeActionRequest?
    public let revokeAllLeases: IPCRevokeAllLeasesRequest?
    public let hostGateRequest: IPCHostGateRequest?

    public init(
        id: UUID = UUID(),
        method: IPCMethod,
        keyStatus: IPCKeyStatusRequest? = nil,
        secretEntry: IPCSecretEntryRequest? = nil,
        brokerRun: IPCBrokerRunRequest? = nil,
        leaseIssue: IPCLeaseIssueRequest? = nil,
        leaseDelegate: IPCLeaseDelegateRequest? = nil,
        leaseRevoke: IPCLeaseRevokeRequest? = nil,
        execWithLease: IPCExecWithLeaseRequest? = nil,
        httpWithLease: IPCHTTPWithLeaseRequest? = nil,
        sealedDropCreate: IPCSealedDropCreateRequest? = nil,
        bridgeAction: IPCBridgeActionRequest? = nil,
        remoteWebStart: IPCRemoteWebStartRequest? = nil,
        authorizeAction: IPCAuthorizeActionRequest? = nil,
        consumeAction: IPCConsumeActionRequest? = nil,
        revokeAllLeases: IPCRevokeAllLeasesRequest? = nil,
        hostGateRequest: IPCHostGateRequest? = nil
    ) {
        self.id = id
        self.method = method
        self.keyStatus = keyStatus
        self.secretEntry = secretEntry
        self.brokerRun = brokerRun
        self.leaseIssue = leaseIssue
        self.leaseDelegate = leaseDelegate
        self.leaseRevoke = leaseRevoke
        self.execWithLease = execWithLease
        self.httpWithLease = httpWithLease
        self.sealedDropCreate = sealedDropCreate
        self.bridgeAction = bridgeAction
        self.remoteWebStart = remoteWebStart
        self.authorizeAction = authorizeAction
        self.consumeAction = consumeAction
        self.revokeAllLeases = revokeAllLeases
        self.hostGateRequest = hostGateRequest
    }
}

/// Wire response envelope returned by `KCSecretMac`. Contains ZERO plaintext secrets.
public struct IPCResponseEnvelope: Codable, Equatable, Sendable {
    public let id: UUID
    public let ok: Bool
    public let exitCode: AgentExitCode
    public let error: AgentErrorPayload?
    public let daemonStatus: IPCDaemonStatus?
    public let keys: [IPCKeyMetadataItem]?
    public let keyMetadata: IPCKeyMetadataItem?
    public let entryResult: IPCSecretEntryResult?
    public let execResult: IPCExecWithLeaseResult?
    public let leaseIssued: IPCLeaseIssuedResult?
    public let leases: [IPCLeaseSummary]?
    public let httpResult: IPCHTTPWithLeaseResult?
    public let sealedDropResult: IPCSealedDropCreateResult?
    public let bridgeResult: IPCBridgeActionResult?
    public let remoteWebResult: IPCRemoteWebStartResult?
    public let actionAuthorized: IPCActionAuthorizedResult?
    public let actionConsumed: IPCActionConsumedResult?
    public let revokeAllResult: IPCRevokeAllLeasesResult?
    public let hostGateListResult: IPCHostGateListResult?
    public let hostGateResult: IPCHostGateResult?
    public let approverDevices: [IPCApproverDevice]?
    public let events: [ApprovalEventPayload]

    public init(
        id: UUID,
        ok: Bool,
        exitCode: AgentExitCode = .ok,
        error: AgentErrorPayload? = nil,
        daemonStatus: IPCDaemonStatus? = nil,
        keys: [IPCKeyMetadataItem]? = nil,
        keyMetadata: IPCKeyMetadataItem? = nil,
        entryResult: IPCSecretEntryResult? = nil,
        execResult: IPCExecWithLeaseResult? = nil,
        leaseIssued: IPCLeaseIssuedResult? = nil,
        leases: [IPCLeaseSummary]? = nil,
        httpResult: IPCHTTPWithLeaseResult? = nil,
        sealedDropResult: IPCSealedDropCreateResult? = nil,
        bridgeResult: IPCBridgeActionResult? = nil,
        remoteWebResult: IPCRemoteWebStartResult? = nil,
        actionAuthorized: IPCActionAuthorizedResult? = nil,
        actionConsumed: IPCActionConsumedResult? = nil,
        revokeAllResult: IPCRevokeAllLeasesResult? = nil,
        hostGateListResult: IPCHostGateListResult? = nil,
        hostGateResult: IPCHostGateResult? = nil,
        approverDevices: [IPCApproverDevice]? = nil,
        events: [ApprovalEventPayload] = []
    ) {
        self.approverDevices = approverDevices
        self.id = id
        self.ok = ok
        self.exitCode = exitCode
        self.error = error
        self.daemonStatus = daemonStatus
        self.keys = keys
        self.keyMetadata = keyMetadata
        self.entryResult = entryResult
        self.execResult = execResult
        self.leaseIssued = leaseIssued
        self.leases = leases
        self.httpResult = httpResult
        self.sealedDropResult = sealedDropResult
        self.bridgeResult = bridgeResult
        self.remoteWebResult = remoteWebResult
        self.actionAuthorized = actionAuthorized
        self.actionConsumed = actionConsumed
        self.revokeAllResult = revokeAllResult
        self.hostGateListResult = hostGateListResult
        self.hostGateResult = hostGateResult
        self.events = events
    }

    public static func failure(
        id: UUID,
        exitCode: AgentExitCode,
        errorCode: AgentErrorCode,
        message: String,
        keys: [String] = [],
        nextAction: String,
        events: [ApprovalEventPayload] = []
    ) -> IPCResponseEnvelope {
        IPCResponseEnvelope(
            id: id,
            ok: false,
            exitCode: exitCode,
            error: AgentErrorPayload(
                error: errorCode,
                message: message,
                keys: keys,
                nextAction: nextAction
            ),
            events: events
        )
    }
}

/// Kernel-attested local peer identity extracted via `getpeereid`, `LOCAL_PEERTOKEN` (`audit_token_t`),
/// `SecCodeCopyGuestWithAttributes` + `SecCodeCopyStaticCode`, and parent process lineage.
public struct IPCPeerContext: Equatable, Sendable {
    public let uid: UInt32
    public let pid: Int32
    public let processName: String
    public let auditTokenData: Data
    public let signingIdentifier: String?
    public let teamIdentifier: String?
    public let cdHashHex: String?
    public let executablePath: String?
    public let isAdHoc: Bool
    public let isHardenedRuntime: Bool
    /// True only when `SecCodeCheckValidity` satisfied the `anchor apple generic` requirement
    /// (Apple-issued certificate chain). Ad-hoc and self-signed binaries are never Apple-generic signed.
    public let isAppleGenericSigned: Bool
    /// True only after an explicit Developer ID Application certificate check against the live peer.
    public let isDeveloperIDApplication: Bool
    public let parentLineage: [ProcessLineageEntry]

    public init(
        uid: UInt32,
        pid: Int32,
        processName: String,
        auditTokenData: Data = Data(),
        signingIdentifier: String? = nil,
        teamIdentifier: String? = nil,
        cdHashHex: String? = nil,
        executablePath: String? = nil,
        isAdHoc: Bool = false,
        isHardenedRuntime: Bool = false,
        isAppleGenericSigned: Bool = false,
        isDeveloperIDApplication: Bool = false,
        parentLineage: [ProcessLineageEntry] = []
    ) {
        self.uid = uid
        self.pid = pid
        self.processName = processName
        self.auditTokenData = auditTokenData
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.cdHashHex = cdHashHex
        self.executablePath = executablePath
        self.isAdHoc = isAdHoc
        self.isHardenedRuntime = isHardenedRuntime
        self.isAppleGenericSigned = isAppleGenericSigned
        self.isDeveloperIDApplication = isDeveloperIDApplication
        self.parentLineage = parentLineage
    }

    /// Stable cryptographic caller identity digest used to isolate Capability Leases and scoped session caches.
    public var identityDigest: String {
        let lineageSummary = parentLineage.prefix(6).map { "\($0.comm):\($0.executablePath)" }.joined(separator: ">")
        let material = [
            String(uid),
            teamIdentifier ?? "",
            signingIdentifier ?? "",
            cdHashHex ?? "",
            executablePath ?? processName,
            lineageSummary,
        ].joined(separator: "|")
        let hash = SHA256.hash(data: Data(material.utf8))
        return hash.map { String(format: "%02x", $0) }.joined()
    }
}

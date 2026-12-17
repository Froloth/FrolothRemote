import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain

/// Method that authorized an unlock or secret execution request.
public enum ApprovalAuthMethod: String, Codable, Equatable, Sendable {
    case localBiometrics = "local_biometrics"
    case localPasscode = "local_passcode"
    case remoteIOSDeviceKey = "remote_ios_device_key"
    case remotePasskey = "remote_passkey"
    case remoteSystemPassword = "remote_system_password"
    case remoteWatchDeviceKey = "remote_watch_device_key"
    case remoteMacDeviceKey = "remote_mac_device_key"
    case cachedSession = "cached_session"
}

/// Physical Apple device class participating in Any-One-Device-Wins approval.
public enum AppleDeviceClass: String, Codable, Equatable, Sendable {
    case mac
    case iPhone = "iphone"
    case iPad = "ipad"
    case watch
    case webPasskey = "web_passkey"

    public var isHighAssuranceBiometricOrPasscode: Bool {
        switch self {
        case .mac, .iPhone, .iPad, .webPasskey:
            return true
        case .watch:
            return false
        }
    }
}

/// Per-item wrapped DEK metadata sent to remote authenticating devices for Zero-Key-When-Locked unwrapping.
public struct WrappedDEKDescriptor: Codable, Equatable, Sendable {
    public let recordID: UUID
    public let lookupName: String
    public let masterKeyID: UUID?
    public let wrappedDEK: Data
    public let aadHeader: ImmutableAADHeader?

    public init(
        recordID: UUID,
        lookupName: String,
        masterKeyID: UUID?,
        wrappedDEK: Data,
        aadHeader: ImmutableAADHeader?
    ) {
        self.recordID = recordID
        self.lookupName = lookupName
        self.masterKeyID = masterKeyID
        self.wrappedDEK = wrappedDEK
        self.aadHeader = aadHeader
    }

    public func canonicalDigest() -> Data {
        var data = Data("wdek-v1|".utf8)
        data.append(Data(recordID.uuidString.utf8))
        data.append(Data("|".utf8))
        data.append(Data(lookupName.utf8))
        data.append(Data("|".utf8))
        data.append(Data((masterKeyID?.uuidString ?? "nil").utf8))
        data.append(Data("|".utf8))
        data.append(wrappedDEK)
        if let aadHeader {
            data.append(Data("|".utf8))
            data.append(aadHeader.canonicalBytes())
        }
        return Data(SHA256.hash(data: data))
    }
}

/// Capabilities reported by the local device authenticator (`LocalAuthentication`).
public struct LocalAuthAvailability: Equatable, Sendable, Codable {
    public let canAuthenticate: Bool
    public let biometryKind: String
    public let passcodeFallbackAvailable: Bool
    public let unavailableReason: String?

    public init(
        canAuthenticate: Bool,
        biometryKind: String,
        passcodeFallbackAvailable: Bool,
        unavailableReason: String? = nil
    ) {
        self.canAuthenticate = canAuthenticate
        self.biometryKind = biometryKind
        self.passcodeFallbackAvailable = passcodeFallbackAvailable
        self.unavailableReason = unavailableReason
    }
}

/// A single or batched secret access / unlock request evaluated by `ApprovalAuthorizer` or `ApprovalArbiter`.
public struct ApprovalRequest: Equatable, Sendable, Codable {
    public let id: UUID
    public let keys: [String]
    public let action: String?
    public let domain: String?
    public let reason: String?
    public let commandSummary: String?
    public let callerProcess: String?
    public let callerIdentityDigest: String?
    public let workingDirectory: String?
    public let requiredAuthLevel: SecretAuthLevel
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool
    public let requesterDeviceID: UUID?
    public let macEphemeralPublicKey: Data?
    public let recipientID: String?
    public let leaseScopeDigest: String?
    public let wrappedDEKs: [WrappedDEKDescriptor]
    public let isPlaintextEquivalentExec: Bool
    public let allowWatchHighRiskApprovals: Bool
    public let createdAt: Date
    public let expiresAt: Date

    enum CodingKeys: String, CodingKey {
        case id
        case keys
        case action
        case domain
        case reason
        case commandSummary
        case callerProcess
        case callerIdentityDigest
        case workingDirectory
        case requiredAuthLevel
        case allowRemoteUnlock
        case preferRemoteUnlock
        case requesterDeviceID
        case macEphemeralPublicKey
        case recipientID
        case leaseScopeDigest
        case wrappedDEKs
        case isPlaintextEquivalentExec
        case allowWatchHighRiskApprovals
        case createdAt
        case expiresAt
    }

    public init(
        id: UUID = UUID(),
        keys: [String],
        action: String? = nil,
        domain: String? = nil,
        reason: String? = nil,
        commandSummary: String? = nil,
        callerProcess: String? = nil,
        callerIdentityDigest: String? = nil,
        workingDirectory: String? = nil,
        requiredAuthLevel: SecretAuthLevel = .standard,
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false,
        requesterDeviceID: UUID? = nil,
        macEphemeralPublicKey: Data? = nil,
        recipientID: String? = nil,
        leaseScopeDigest: String? = nil,
        wrappedDEKs: [WrappedDEKDescriptor] = [],
        isPlaintextEquivalentExec: Bool = false,
        allowWatchHighRiskApprovals: Bool = false,
        createdAt: Date = Date(),
        timeoutSeconds: TimeInterval = 120
    ) {
        self.id = id
        self.keys = keys
        self.action = action
        self.domain = domain
        self.reason = reason
        self.commandSummary = commandSummary
        self.callerProcess = callerProcess
        self.callerIdentityDigest = callerIdentityDigest
        self.workingDirectory = workingDirectory
        self.requiredAuthLevel = (isPlaintextEquivalentExec ? .strict : requiredAuthLevel)
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
        self.requesterDeviceID = requesterDeviceID
        self.macEphemeralPublicKey = macEphemeralPublicKey
        self.recipientID = recipientID
        self.leaseScopeDigest = leaseScopeDigest
        self.wrappedDEKs = wrappedDEKs
        self.isPlaintextEquivalentExec = isPlaintextEquivalentExec
        self.allowWatchHighRiskApprovals = allowWatchHighRiskApprovals
        let normalizedCreated = Date(timeIntervalSince1970: floor(createdAt.timeIntervalSince1970))
        let normalizedExpires = Date(timeIntervalSince1970: floor(createdAt.addingTimeInterval(timeoutSeconds).timeIntervalSince1970))
        self.createdAt = normalizedCreated
        self.expiresAt = normalizedExpires
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(UUID.self, forKey: .id)
        self.keys = try c.decode([String].self, forKey: .keys)
        self.action = try c.decodeIfPresent(String.self, forKey: .action)
        self.domain = try c.decodeIfPresent(String.self, forKey: .domain)
        self.reason = try c.decodeIfPresent(String.self, forKey: .reason)
        self.commandSummary = try c.decodeIfPresent(String.self, forKey: .commandSummary)
        self.callerProcess = try c.decodeIfPresent(String.self, forKey: .callerProcess)
        self.callerIdentityDigest = try c.decodeIfPresent(String.self, forKey: .callerIdentityDigest)
        self.workingDirectory = try c.decodeIfPresent(String.self, forKey: .workingDirectory)
        self.requiredAuthLevel = try c.decodeIfPresent(SecretAuthLevel.self, forKey: .requiredAuthLevel) ?? .standard
        self.allowRemoteUnlock = try c.decodeIfPresent(Bool.self, forKey: .allowRemoteUnlock) ?? true
        self.preferRemoteUnlock = try c.decodeIfPresent(Bool.self, forKey: .preferRemoteUnlock) ?? false
        self.requesterDeviceID = try c.decodeIfPresent(UUID.self, forKey: .requesterDeviceID)
        self.macEphemeralPublicKey = try c.decodeIfPresent(Data.self, forKey: .macEphemeralPublicKey)
        self.recipientID = try c.decodeIfPresent(String.self, forKey: .recipientID)
        self.leaseScopeDigest = try c.decodeIfPresent(String.self, forKey: .leaseScopeDigest)
        self.wrappedDEKs = try c.decodeIfPresent([WrappedDEKDescriptor].self, forKey: .wrappedDEKs) ?? []
        self.isPlaintextEquivalentExec = try c.decodeIfPresent(Bool.self, forKey: .isPlaintextEquivalentExec) ?? false
        self.allowWatchHighRiskApprovals = try c.decodeIfPresent(Bool.self, forKey: .allowWatchHighRiskApprovals) ?? false
        self.createdAt = try c.decode(Date.self, forKey: .createdAt)
        self.expiresAt = try c.decode(Date.self, forKey: .expiresAt)
    }

    public var isPermanentLease: Bool {
        actionKind == .issueLease && (leaseScopeDigest?.contains("|permanent=true|") == true)
    }

    /// True when the approving device must collect a one-time secret (e.g. secret entry or Mac admin
    /// password for a host permission gate) and return it E2EE-sealed to `macEphemeralPublicKey`.
    public var requiresEphemeralSecretInput: Bool {
        actionKind == .requestSecretEntry
            || (actionKind == .hostGate && keys.isEmpty && macEphemeralPublicKey != nil)
            || isDesignStudioPairingConsent
    }

    /// Design Studio "approve this device pairing" consent. The approver must type the confirmation number shown
    /// on the requesting device (stage 3); the number is sealed to `macEphemeralPublicKey`, so a plain approve,
    /// a session approve, a notification action, a Watch or an older client that cannot enter it never wins.
    public var isDesignStudioPairingConsent: Bool {
        actionKind == .agentTool && keys.isEmpty && domain == DesignStudioPairingConsent.subject
            && macEphemeralPublicKey != nil
    }

    public var requiresHighAssuranceApproval: Bool {
        requiredAuthLevel == .strict
            || actionKind == .sealedDrop || actionKind == .createSealedDrop
            || actionKind == .hostGate
            || isPlaintextEquivalentExec
            || isPermanentLease
    }

    public var displayReason: String {
        let keyList = keys.joined(separator: ", ")
        var prefix = "Approve"
        if let action, !action.isEmpty {
            prefix += " \(action)"
        } else {
            prefix += " access"
        }
        if !keyList.isEmpty {
            prefix += " for \(keyList)"
        }
        if let domain, !domain.isEmpty {
            prefix += " on \(domain)"
        }
        if isPermanentLease {
            prefix = "[영구 리스 · 만료 없음 · 횟수 제한 없음] \(prefix)"
        }
        if isPlaintextEquivalentExec {
            prefix = "[HIGH RISK: Plaintext-Equivalent Shell/Interpreter] \(prefix)"
        }
        if let reason, !reason.isEmpty {
            return "\(prefix): \(reason)"
        }
        if let commandSummary, !commandSummary.isEmpty {
            return "\(prefix) ('\(commandSummary)')"
        }
        return prefix
    }
}

/// Canonical deterministic digest for WYSIWYS ("What You See Is What You Sign") remote approvals.
public enum CanonicalRequestDigest {
    public static func compute(for request: ApprovalRequest, challengeNonce: Data) -> Data {
        var data = Data("kc-req-v3".utf8)
        append(request.id.uuidString, to: &data)
        appendOptional(request.requesterDeviceID?.uuidString, to: &data)
        appendData(request.macEphemeralPublicKey ?? Data(), to: &data)
        let sortedKeys = request.keys.sorted()
        var countBE = UInt32(sortedKeys.count).bigEndian
        data.append(Data(bytes: &countBE, count: 4))
        for k in sortedKeys {
            append(k, to: &data)
        }
        appendOptional(request.action, to: &data)
        appendOptional(request.domain, to: &data)
        appendOptional(request.commandSummary, to: &data)
        appendOptional(request.callerIdentityDigest ?? request.callerProcess, to: &data)
        appendOptional(request.recipientID, to: &data)
        appendOptional(request.leaseScopeDigest, to: &data)
        append(request.requiredAuthLevel.rawValue, to: &data)
        data.append(request.isPlaintextEquivalentExec ? 1 : 0)
        var expBE = Int64(floor(request.expiresAt.timeIntervalSince1970)).bigEndian
        data.append(Data(bytes: &expBE, count: 8))
        appendData(challengeNonce, to: &data)

        let sortedDEKs = request.wrappedDEKs.sorted { $0.recordID.uuidString < $1.recordID.uuidString }
        var dekCountBE = UInt32(sortedDEKs.count).bigEndian
        data.append(Data(bytes: &dekCountBE, count: 4))
        for dek in sortedDEKs {
            appendData(dek.canonicalDigest(), to: &data)
        }
        return Data(SHA256.hash(data: data))
    }

    private static func append(_ value: String, to out: inout Data) {
        appendData(Data(value.utf8), to: &out)
    }

    private static func appendOptional(_ value: String?, to out: inout Data) {
        if let value {
            out.append(1)
            append(value, to: &out)
        } else {
            out.append(0)
        }
    }

    private static func appendData(_ bytes: Data, to out: inout Data) {
        var lenBE = UInt32(bytes.count).bigEndian
        out.append(Data(bytes: &lenBE, count: 4))
        out.append(bytes)
    }
}

/// Outcome of an authorization attempt (local or remote).
public enum ApprovalDecision: Equatable, Sendable, Codable {
    case approved(method: ApprovalAuthMethod, cacheEligible: Bool, grantedAt: Date, deviceName: String?)
    case denied(reason: String?)
    case timedOut
    case unavailable(String)

    public var isApproved: Bool {
        if case .approved = self {
            return true
        }
        return false
    }
}

/// Local device owner authenticator (e.g. macOS Touch ID / Watch / system password via `LocalAuthentication`).
public protocol LocalAuthenticator: Sendable {
    func availability() -> LocalAuthAvailability
    func authenticate(reason: String) throws -> ApprovalAuthMethod
}

public enum LocalAuthError: Error, Equatable, CustomStringConvertible {
    case cancelled
    case unavailable(String)
    case failed(String)

    public var description: String {
        switch self {
        case .cancelled:
            return "Local authentication was cancelled by the user."
        case let .unavailable(reason):
            return "Local authentication is unavailable: \(reason)"
        case let .failed(reason):
            return "Local authentication failed: \(reason)"
        }
    }
}

/// First-class remote approval & unlock channel (e.g. iPhone Face ID via Secure Enclave Device Key or WebAuthn Passkey).
public protocol RemoteApprovalChannel: Sendable {
    var channelName: String { get }
    var isAvailable: Bool { get }
    func requestApproval(_ request: ApprovalRequest) throws -> ApprovalDecision
}

/// Unified authorizer interface used by CLI, Mac daemon, and future remote handlers.
public protocol ApprovalAuthorizer: Sendable {
    func authorize(_ request: ApprovalRequest) throws -> ApprovalDecision
}

/// Context-scoped cache key isolating cached approvals by caller identity, action, domain, and command.
public struct SessionApprovalScope: Hashable, Sendable {
    public let callerIdentityDigest: String
    public let action: String
    public let domain: String
    public let commandSummary: String

    public init(for request: ApprovalRequest) {
        self.callerIdentityDigest = request.callerIdentityDigest ?? request.callerProcess ?? "anonymous"
        self.action = request.action ?? ""
        self.domain = request.domain ?? ""
        self.commandSummary = request.commandSummary ?? ""
    }

    public static let unscoped = SessionApprovalScope(
        callerIdentityDigest: "*",
        action: "*",
        domain: "*",
        commandSummary: "*"
    )

    private init(callerIdentityDigest: String, action: String, domain: String, commandSummary: String) {
        self.callerIdentityDigest = callerIdentityDigest
        self.action = action
        self.domain = domain
        self.commandSummary = commandSummary
    }
}

/// Thread-safe short-lived approval session cache (default 5 minutes for `.standard` keys).
/// Isolated per caller/action/domain/command scope when `enforceCallerScope == true`.
/// `.strict`, `--once`, and shell-equivalent executions never read from or write to this cache.
public final class SessionApprovalCache: @unchecked Sendable {
    public static let defaultTTL: TimeInterval = 300

    private struct CacheEntryKey: Hashable {
        let keyName: String
        let scope: SessionApprovalScope
    }

    private let lock = NSLock()
    private var expirations: [CacheEntryKey: Date] = [:]
    public let ttl: TimeInterval
    public let enforceCallerScope: Bool

    public init(ttl: TimeInterval = SessionApprovalCache.defaultTTL, enforceCallerScope: Bool = true) {
        self.ttl = ttl
        self.enforceCallerScope = enforceCallerScope
    }

    public func isAllApproved(keys: [String], asOf now: Date) -> Bool {
        isAllApproved(keys: keys, scope: .unscoped, asOf: now)
    }

    public func isAllApproved(for request: ApprovalRequest, asOf now: Date) -> Bool {
        guard !request.requiresHighAssuranceApproval else { return false }
        let scope = enforceCallerScope ? SessionApprovalScope(for: request) : .unscoped
        return isAllApproved(keys: request.keys, scope: scope, asOf: now)
    }

    public func isAllApproved(keys: [String], scope: SessionApprovalScope, asOf now: Date) -> Bool {
        guard !keys.isEmpty else { return false }
        lock.lock()
        defer { lock.unlock() }
        pruneExpiredLocked(asOf: now)
        for key in keys {
            let entryKey = CacheEntryKey(keyName: key, scope: scope)
            guard let expiresAt = expirations[entryKey], now < expiresAt else {
                return false
            }
        }
        return true
    }

    public func recordApproval(keys: [String], grantedAt: Date) {
        recordApproval(keys: keys, scope: .unscoped, grantedAt: grantedAt)
    }

    public func recordApproval(for request: ApprovalRequest, grantedAt: Date) {
        guard !request.requiresHighAssuranceApproval else { return }
        let scope = enforceCallerScope ? SessionApprovalScope(for: request) : .unscoped
        recordApproval(keys: request.keys, scope: scope, grantedAt: grantedAt)
    }

    public func recordApproval(keys: [String], scope: SessionApprovalScope, grantedAt: Date) {
        lock.lock()
        defer { lock.unlock() }
        let expiresAt = grantedAt.addingTimeInterval(ttl)
        for key in keys {
            expirations[CacheEntryKey(keyName: key, scope: scope)] = expiresAt
        }
    }

    public func invalidate(keys: [String]? = nil) {
        lock.lock()
        defer { lock.unlock() }
        if let keys {
            let keySet = Set(keys)
            expirations = expirations.filter { !keySet.contains($0.key.keyName) }
        } else {
            expirations.removeAll()
        }
    }

    private func pruneExpiredLocked(asOf now: Date) {
        expirations = expirations.filter { _, expiresAt in now < expiresAt }
    }
}

/// Bidirectional local + remote unlock coordinator.
/// - Evaluates short-lived session cache ONLY for `.standard` requests (and ONLY when cache opt-in was explicitly granted).
/// - Batches multi-key requests into a single owner prompt.
public final class UnlockCoordinator: ApprovalAuthorizer, @unchecked Sendable {
    public let localAuthenticator: any LocalAuthenticator
    public let remoteChannel: (any RemoteApprovalChannel)?
    public let cache: SessionApprovalCache
    public let autoCacheLocalStandardAuth: Bool
    private let now: @Sendable () -> Date

    public init(
        localAuthenticator: any LocalAuthenticator,
        remoteChannel: (any RemoteApprovalChannel)? = nil,
        cache: SessionApprovalCache = SessionApprovalCache(),
        autoCacheLocalStandardAuth: Bool = false,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.localAuthenticator = localAuthenticator
        self.remoteChannel = remoteChannel
        self.cache = cache
        self.autoCacheLocalStandardAuth = autoCacheLocalStandardAuth
        self.now = now
    }

    public func authorize(_ request: ApprovalRequest) throws -> ApprovalDecision {
        let currentTime = now()

        // 1. Check short-lived scoped session cache for `.standard` requests only.
        if !request.requiresHighAssuranceApproval,
           cache.isAllApproved(for: request, asOf: currentTime) {
            return .approved(
                method: .cachedSession,
                cacheEligible: true,
                grantedAt: currentTime,
                deviceName: nil
            )
        }

        // 2. If remote unlock is explicitly preferred and available, route directly to remote channel.
        if request.preferRemoteUnlock, request.allowRemoteUnlock,
           let remote = remoteChannel, remote.isAvailable {
            let decision = try remote.requestApproval(request)
            recordCacheIfEligible(decision: decision, request: request)
            return decision
        }

        // 3. Attempt local device owner authentication (Touch ID / Watch / system password).
        let localAvail = localAuthenticator.availability()
        if localAvail.canAuthenticate {
            do {
                let method = try localAuthenticator.authenticate(reason: request.displayReason)
                let grantedAt = now()
                let cacheEligible = autoCacheLocalStandardAuth && !request.requiresHighAssuranceApproval
                let decision = ApprovalDecision.approved(
                    method: method,
                    cacheEligible: cacheEligible,
                    grantedAt: grantedAt,
                    deviceName: nil
                )
                recordCacheIfEligible(decision: decision, request: request)
                return decision
            } catch LocalAuthError.cancelled {
                return .denied(reason: LocalAuthError.cancelled.description)
            } catch LocalAuthError.unavailable(let reason) {
                if request.allowRemoteUnlock, let remote = remoteChannel, remote.isAvailable {
                    let decision = try remote.requestApproval(request)
                    recordCacheIfEligible(decision: decision, request: request)
                    return decision
                }
                return .unavailable(reason)
            } catch {
                return .denied(reason: String(describing: error))
            }
        }

        // 4. Local authentication unavailable -> remote unlock fallback.
        if request.allowRemoteUnlock, let remote = remoteChannel, remote.isAvailable {
            let decision = try remote.requestApproval(request)
            recordCacheIfEligible(decision: decision, request: request)
            return decision
        }

        return .unavailable(localAvail.unavailableReason ?? "No local or remote approval channel is available.")
    }

    private func recordCacheIfEligible(decision: ApprovalDecision, request: ApprovalRequest) {
        guard !request.requiresHighAssuranceApproval else { return }
        if case let .approved(_, cacheEligible, grantedAt, _) = decision, cacheEligible {
            cache.recordApproval(for: request, grantedAt: grantedAt)
        }
    }
}

/// Constants shared by the daemon and approving devices for Design Studio pairing consent.
public enum DesignStudioPairingConsent {
    public static let subject = "design-studio"
    public static let operation = "approve_pairing"
    public static let confirmationLabel = "ds-pair-confirm-v1"
    public static let confirmationDigits = 6

    /// Digits only, exactly six; anything else is not a confirmation number.
    public static func normalize(_ entered: String) -> String? {
        let digits = entered.filter { !$0.isWhitespace && $0 != "-" }
        guard digits.count == confirmationDigits, digits.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return digits
    }

    /// SHA-256(label ‖ salt ‖ number), the value Design Studio sends as `confirmationCommitment`.
    public static func commitment(salt: Data, number: String) -> Data {
        var data = Data(confirmationLabel.utf8)
        data.append(salt)
        data.append(Data(number.utf8))
        return Data(SHA256.hash(data: data))
    }
}

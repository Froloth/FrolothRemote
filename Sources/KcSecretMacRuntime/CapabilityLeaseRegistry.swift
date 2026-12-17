import Foundation
import KcSecretDomain
import KcSecretProtocol

/// Execution classification used to gate `exec_with_lease` and `run` when shells or interpreters are invoked.
public struct CommandExecutionClassification: Equatable, Sendable {
    public let executableBasename: String
    public let resolvedPath: String
    public let isPlaintextEquivalentExec: Bool
    public let matchedInterpreter: String?
    public let requiredAuthLevel: SecretAuthLevel

    public init(
        executableBasename: String,
        resolvedPath: String,
        isPlaintextEquivalentExec: Bool,
        matchedInterpreter: String?,
        requiredAuthLevel: SecretAuthLevel
    ) {
        self.executableBasename = executableBasename
        self.resolvedPath = resolvedPath
        self.isPlaintextEquivalentExec = isPlaintextEquivalentExec
        self.matchedInterpreter = matchedInterpreter
        self.requiredAuthLevel = requiredAuthLevel
    }
}

/// Classifies target executables by resolved path + basename to prevent trivial alias or path bypasses.
public enum ShellExecutionClassifier {
    public static let highRiskInterpreters: Set<String> = [
        "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh",
        "python", "python2", "python3",
        "node", "nodejs", "deno", "bun",
        "ruby", "perl", "php", "lua",
        "env", "printenv", "osascript", "swift", "pwsh", "tclsh", "expect",
    ]

    public static func classify(command: String, arguments: [String] = []) -> CommandExecutionClassification {
        let resolvedURL = URL(fileURLWithPath: command).resolvingSymlinksInPath().standardizedFileURL
        let resolvedPath = resolvedURL.path
        let basename = URL(fileURLWithPath: command).lastPathComponent.lowercased()
        let resolvedBasename = resolvedURL.lastPathComponent.lowercased()

        // Strip version suffixes like python3.12 -> python3 or python
        func matchesInterpreter(_ candidate: String) -> String? {
            if highRiskInterpreters.contains(candidate) {
                return candidate
            }
            for prefix in ["python", "ruby", "perl", "php", "node", "bash", "zsh"] {
                if candidate.hasPrefix(prefix),
                   candidate.dropFirst(prefix.count).allSatisfy({ $0.isNumber || $0 == "." }) {
                    return candidate
                }
            }
            return nil
        }

        var matched = matchesInterpreter(resolvedBasename) ?? matchesInterpreter(basename)
        // Inspect chained invocation via `env -S` or `env VAR=VAL sh ...`
        if matched == "env" {
            for arg in arguments where !arg.hasPrefix("-") && !arg.contains("=") {
                let inner = URL(fileURLWithPath: arg).lastPathComponent.lowercased()
                if let sub = matchesInterpreter(inner) {
                    matched = "env->\(sub)"
                }
                break
            }
        }

        let isPlaintextEquiv = (matched != nil)
        return CommandExecutionClassification(
            executableBasename: resolvedBasename.isEmpty ? basename : resolvedBasename,
            resolvedPath: resolvedPath,
            isPlaintextEquivalentExec: isPlaintextEquiv,
            matchedInterpreter: matched,
            requiredAuthLevel: isPlaintextEquiv ? .strict : .standard
        )
    }
}

public enum CapabilityLeaseError: Error, Equatable, CustomStringConvertible {
    case invalidRequest(String)
    case leaseNotFound(UUID)
    case leaseExpired(UUID)
    case leaseRevoked(UUID)
    case leaseExhausted(UUID)
    case callerIdentityMismatch
    case depthLimitExceeded
    case scopeEscalation(String)
    case shellExecutionRequiresStrictPolicy(String)

    public var description: String {
        switch self {
        case let .invalidRequest(reason):
            return "Invalid capability lease request: \(reason)"
        case let .leaseNotFound(id):
            return "Capability lease not found: \(id.uuidString)"
        case let .leaseExpired(id):
            return "Capability lease expired: \(id.uuidString)"
        case let .leaseRevoked(id):
            return "Capability lease revoked: \(id.uuidString)"
        case let .leaseExhausted(id):
            return "Capability lease usage budget exhausted: \(id.uuidString)"
        case .callerIdentityMismatch:
            return "Caller identity does not match capability lease holder."
        case .depthLimitExceeded:
            return "Capability lease delegation depth exceeded."
        case let .scopeEscalation(reason):
            return "Capability lease delegation cannot widen scope: \(reason)"
        case let .shellExecutionRequiresStrictPolicy(interp):
            return "Shell/interpreter execution (\(interp)) is blocked by this lease scope."
        }
    }
}

public struct CapabilityLeaseRecord: Sendable, Identifiable {
    public let id: UUID
    public let rootLeaseID: UUID
    public let parentLeaseID: UUID?
    public let holderDigest: String
    /// In-memory binding for Studio remote consent. Never delegated or serialized.
    var studioApproverPin: DesignStudioApproverPin?
    public let allowedKeys: Set<String>
    public let allowedActions: [CapabilityActionKind]
    public let isPermanent: Bool
    public var remainingUses: Int?
    public let initialUses: Int?
    public var usedCount: Int
    public let depth: Int
    public let maxDepth: Int
    public let createdAt: Date
    public let expiresAt: Date?
    public let monotonicDeadline: ContinuousClock.Instant?
    public var revokedAt: Date?
    public var revocationReason: String?
    public var childLeaseIDs: [UUID]
    public let callerProcess: String?
    public let reason: String?

    public var scopeSummary: String {
        let keysDesc = allowedKeys.sorted().joined(separator: ",")
        let actDesc = allowedActions.map(\.summaryDescription).joined(separator: ";")
        return "keys=[\(keysDesc)] actions=[\(actDesc)]"
    }
}

/// Thread-safe Capability Lease broker matching the `CapabilityLease.tla` specification:
/// atomic parent budget debit on delegation, monotonic TTL enforcement, cascading subtree revocation,
/// and encrypted/integrity-protected persistence for explicitly approved permanent (standing) leases.
public final class CapabilityLeaseRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private let nowWall: @Sendable () -> Date
    private let nowMonotonic: @Sendable () -> ContinuousClock.Instant
    private let persistence: (any PermanentLeaseStoring)?
    private var leases: [UUID: CapabilityLeaseRecord] = [:]
    public private(set) var persistenceLoadError: String?

    public init(
        nowWall: @escaping @Sendable () -> Date = { Date() },
        nowMonotonic: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now },
        persistence: (any PermanentLeaseStoring)? = nil
    ) {
        self.nowWall = nowWall
        self.nowMonotonic = nowMonotonic
        self.persistence = persistence
        if let persistence {
            do {
                let persisted = try persistence.load()
                for item in persisted {
                    let cleanKeys = Set(item.keys.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
                    guard !cleanKeys.isEmpty,
                          !item.allowedActions.isEmpty,
                          !item.allowedActions.contains(where: \.isNonSecret),
                          !item.holderDigest.isEmpty else {
                        continue
                    }
                    let record = CapabilityLeaseRecord(
                        id: item.id,
                        rootLeaseID: item.id,
                        parentLeaseID: nil,
                        holderDigest: item.holderDigest,
                        allowedKeys: cleanKeys,
                        allowedActions: item.allowedActions,
                        isPermanent: true,
                        remainingUses: nil,
                        initialUses: nil,
                        usedCount: max(0, item.usedCount),
                        depth: 0,
                        maxDepth: max(0, min(item.maxDepth, 8)),
                        createdAt: item.createdAt,
                        expiresAt: nil,
                        monotonicDeadline: nil,
                        revokedAt: nil,
                        revocationReason: nil,
                        childLeaseIDs: [],
                        callerProcess: item.callerProcess,
                        reason: item.reason
                    )
                    self.leases[record.id] = record
                }
            } catch {
                // Fail closed: corrupted or tampered store loads zero permanent leases.
                self.persistenceLoadError = String(describing: error)
            }
        }
    }

    public func issueLease(
        keys: [String],
        allowedActions: [CapabilityActionKind],
        holderDigest: String,
        maxUses: Int,
        ttlSeconds: Int,
        maxDepth: Int,
        permanent: Bool = false,
        callerProcess: String? = nil,
        reason: String? = nil,
        studioApproverPin: DesignStudioApproverPin? = nil
    ) throws -> CapabilityLeaseRecord {
        let cleanKeys = Set(keys.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        guard !allowedActions.isEmpty else {
            throw CapabilityLeaseError.invalidRequest("At least one capability action must be bound to the lease.")
        }
        if permanent {
            guard !cleanKeys.isEmpty else {
                throw CapabilityLeaseError.invalidRequest("Permanent leases must bind at least one secret key.")
            }
            guard !allowedActions.contains(where: \.isNonSecret) else {
                throw CapabilityLeaseError.invalidRequest("Non-secret UI/agent-tool actions cannot use permanent leases.")
            }
        }
        // Keyless leases are only valid when EVERY action is non-secret (`.uiApp` / `.agentTool`).
        // Any secret-bearing action (`.exec`, `.httpProxy`, `.webLogin`, `.webRequest`) requires bound keys.
        guard !cleanKeys.isEmpty || allowedActions.allSatisfy(\.isNonSecret) else {
            throw CapabilityLeaseError.invalidRequest("At least one key must be bound to the lease.")
        }
        guard !holderDigest.isEmpty else {
            throw CapabilityLeaseError.invalidRequest("Caller identity digest is required.")
        }
        let boundedMaxDepth = max(0, min(maxDepth, 8))

        let id = UUID()
        let wallNow = nowWall()
        let monoNow = nowMonotonic()
        var record: CapabilityLeaseRecord
        if permanent {
            record = CapabilityLeaseRecord(
                id: id,
                rootLeaseID: id,
                parentLeaseID: nil,
                holderDigest: holderDigest,
                allowedKeys: cleanKeys,
                allowedActions: allowedActions,
                isPermanent: true,
                remainingUses: nil,
                initialUses: nil,
                usedCount: 0,
                depth: 0,
                maxDepth: boundedMaxDepth,
                createdAt: wallNow,
                expiresAt: nil,
                monotonicDeadline: nil,
                revokedAt: nil,
                revocationReason: nil,
                childLeaseIDs: [],
                callerProcess: callerProcess,
                reason: reason
            )
        } else {
            let boundedUses = max(1, min(maxUses, 100))
            let boundedTTL = max(1, min(ttlSeconds, 86_400))
            record = CapabilityLeaseRecord(
                id: id,
                rootLeaseID: id,
                parentLeaseID: nil,
                holderDigest: holderDigest,
                allowedKeys: cleanKeys,
                allowedActions: allowedActions,
                isPermanent: false,
                remainingUses: boundedUses,
                initialUses: boundedUses,
                usedCount: 0,
                depth: 0,
                maxDepth: boundedMaxDepth,
                createdAt: wallNow,
                expiresAt: wallNow.addingTimeInterval(TimeInterval(boundedTTL)),
                monotonicDeadline: monoNow.advanced(by: .seconds(boundedTTL)),
                revokedAt: nil,
                revocationReason: nil,
                childLeaseIDs: [],
                callerProcess: callerProcess,
                reason: reason
            )
        }

        record.studioApproverPin = studioApproverPin
        lock.lock()
        leases[id] = record
        if permanent {
            do {
                try persistActivePermanentLeasesLocked()
            } catch {
                leases.removeValue(forKey: id)
                lock.unlock()
                throw error
            }
        }
        lock.unlock()
        return record
    }

    public func delegateLease(
        parentLeaseID: UUID,
        callerDigest: String,
        toHolderDigest: String?,
        keys: [String],
        allowedActions: [CapabilityActionKind],
        uses: Int,
        ttlSeconds: Int?
    ) throws -> CapabilityLeaseRecord {
        lock.lock()
        defer { lock.unlock() }

        guard var parent = leases[parentLeaseID] else {
            throw CapabilityLeaseError.leaseNotFound(parentLeaseID)
        }
        try validateLiveLease(&parent, expectedHolder: callerDigest)

        guard parent.depth < parent.maxDepth else {
            throw CapabilityLeaseError.depthLimitExceeded
        }
        guard uses >= 1 else {
            throw CapabilityLeaseError.invalidRequest("Delegated lease uses must be >= 1.")
        }
        let childUses: Int
        if parent.isPermanent {
            // Delegated children are always bounded even when derived from a permanent parent.
            childUses = min(uses, 100)
        } else {
            guard let parentRem = parent.remainingUses, uses <= parentRem else {
                throw CapabilityLeaseError.leaseExhausted(parentLeaseID)
            }
            childUses = uses
        }

        let cleanKeys = Set(keys.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        guard !cleanKeys.isEmpty else {
            throw CapabilityLeaseError.invalidRequest("Delegated lease must select at least one key.")
        }
        guard cleanKeys.isSubset(of: parent.allowedKeys) else {
            throw CapabilityLeaseError.scopeEscalation("Child keys exceed parent allowed keys.")
        }
        guard !allowedActions.isEmpty else {
            throw CapabilityLeaseError.invalidRequest("Delegated lease must select at least one action.")
        }
        for childAction in allowedActions {
            guard isActionSubset(child: childAction, allowedByAnyOf: parent.allowedActions) else {
                throw CapabilityLeaseError.scopeEscalation("Child action '\(childAction.summaryDescription)' widens parent scope.")
            }
        }

        let monoNow = nowMonotonic()
        let wallNow = nowWall()
        let requestedTTL = min(ttlSeconds.map { max(1, $0) } ?? 86_400, 86_400)
        let childMonoDeadline: ContinuousClock.Instant
        let childWallDeadline: Date
        if let parentMono = parent.monotonicDeadline, let parentWall = parent.expiresAt {
            childMonoDeadline = min(parentMono, monoNow.advanced(by: .seconds(requestedTTL)))
            childWallDeadline = min(parentWall, wallNow.addingTimeInterval(TimeInterval(requestedTTL)))
        } else {
            let boundedChildTTL = ttlSeconds.map { max(1, min($0, 86_400)) } ?? 300
            childMonoDeadline = monoNow.advanced(by: .seconds(boundedChildTTL))
            childWallDeadline = wallNow.addingTimeInterval(TimeInterval(boundedChildTTL))
        }

        let childID = UUID()
        let nextHolder = (toHolderDigest?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap {
            $0.isEmpty ? nil : $0
        } ?? callerDigest

        // Atomic debit of bounded parent budget so parent + children never exceed parent's remaining uses.
        if let parentRem = parent.remainingUses {
            parent.remainingUses = parentRem - childUses
        }
        parent.childLeaseIDs.append(childID)
        leases[parent.id] = parent

        let child = CapabilityLeaseRecord(
            id: childID,
            rootLeaseID: parent.rootLeaseID,
            parentLeaseID: parent.id,
            holderDigest: nextHolder,
            allowedKeys: cleanKeys,
            allowedActions: allowedActions,
            isPermanent: false,
            remainingUses: childUses,
            initialUses: childUses,
            usedCount: 0,
            depth: parent.depth + 1,
            maxDepth: parent.maxDepth,
            createdAt: wallNow,
            expiresAt: childWallDeadline,
            monotonicDeadline: childMonoDeadline,
            revokedAt: nil,
            revocationReason: nil,
            childLeaseIDs: [],
            callerProcess: parent.callerProcess,
            reason: parent.reason
        )
        leases[childID] = child
        return child
    }

    public func consumeForExecution(
        leaseID: UUID,
        callerDigest: String,
        command: String,
        arguments: [String],
        requestedKeys: [String]
    ) throws -> CapabilityLeaseRecord {
        let classification = ShellExecutionClassifier.classify(command: command, arguments: arguments)
        let cleanKeys = Set(requestedKeys)

        lock.lock()
        defer { lock.unlock() }

        guard var record = leases[leaseID] else {
            throw CapabilityLeaseError.leaseNotFound(leaseID)
        }
        try validateLiveLease(&record, expectedHolder: callerDigest)

        if !record.isPermanent {
            guard let remaining = record.remainingUses, remaining >= 1 else {
                throw CapabilityLeaseError.leaseExhausted(leaseID)
            }
        }
        guard !cleanKeys.isEmpty, cleanKeys.isSubset(of: record.allowedKeys) else {
            throw CapabilityLeaseError.scopeEscalation("Requested keys exceed lease allowedKeys.")
        }

        let execActions = record.allowedActions.filter {
            if case .exec = $0 { return true }
            return false
        }
        guard !execActions.isEmpty else {
            throw CapabilityLeaseError.scopeEscalation("Lease does not permit command execution.")
        }

        var pathPermitted = false
        var shellAllowedIfNeeded = false
        for action in execActions {
            if case let .exec(binaryPaths, allowShell) = action {
                let matchesBinary: Bool
                if binaryPaths.isEmpty {
                    matchesBinary = true
                } else {
                    matchesBinary = binaryPaths.contains { allowed in
                        let normalized = URL(fileURLWithPath: allowed).resolvingSymlinksInPath().standardizedFileURL.path
                        return allowed == command
                            || normalized == classification.resolvedPath
                            || URL(fileURLWithPath: allowed).lastPathComponent == classification.executableBasename
                    }
                }
                if matchesBinary {
                    pathPermitted = true
                    if !classification.isPlaintextEquivalentExec || allowShell {
                        shellAllowedIfNeeded = true
                        break
                    }
                }
            }
        }

        guard pathPermitted else {
            throw CapabilityLeaseError.scopeEscalation("Executable '\(command)' not allowed by lease.")
        }
        guard shellAllowedIfNeeded else {
            throw CapabilityLeaseError.shellExecutionRequiresStrictPolicy(
                classification.matchedInterpreter ?? classification.executableBasename
            )
        }

        if let remaining = record.remainingUses {
            record.remainingUses = remaining - 1
        }
        record.usedCount += 1
        leases[leaseID] = record
        return record
    }

    public func consumeForHTTP(
        leaseID: UUID,
        callerDigest: String,
        keyName: String,
        domain: String,
        method: String,
        path: String
    ) throws -> CapabilityLeaseRecord {
        lock.lock()
        defer { lock.unlock() }

        guard var record = leases[leaseID] else {
            throw CapabilityLeaseError.leaseNotFound(leaseID)
        }
        try validateLiveLease(&record, expectedHolder: callerDigest)

        if !record.isPermanent {
            guard let remaining = record.remainingUses, remaining >= 1 else {
                throw CapabilityLeaseError.leaseExhausted(leaseID)
            }
        }
        guard record.allowedKeys.contains(keyName) else {
            throw CapabilityLeaseError.scopeEscalation("Key '\(keyName)' not allowed by lease.")
        }

        let normalizedDomain = domain.lowercased()
        let normalizedMethod = method.uppercased()
        let cleanPath = path.isEmpty ? "/" : path

        let permitted = record.allowedActions.contains { action in
            switch action {
            case let .httpProxy(domains, methods, pathPrefixes):
                let domainOK = domains.contains { Self.domainMatches(candidate: normalizedDomain, rule: $0) }
                let methodOK = methods.isEmpty || methods.contains { $0.uppercased() == normalizedMethod }
                let pathOK = pathPrefixes.isEmpty || pathPrefixes.contains { cleanPath.hasPrefix($0) }
                return domainOK && methodOK && pathOK
            case let .webRequest(domains):
                return domains.contains { Self.domainMatches(candidate: normalizedDomain, rule: $0) }
            default:
                return false
            }
        }
        guard permitted else {
            throw CapabilityLeaseError.scopeEscalation("HTTP request to '\(domain)\(cleanPath)' exceeds lease scope.")
        }

        if let remaining = record.remainingUses {
            record.remainingUses = remaining - 1
        }
        record.usedCount += 1
        leases[leaseID] = record
        return record
    }

    /// Consumes one use of a non-secret `.uiApp` / `.agentTool` lease. Never touches vault keys.
    public func consumeForAction(
        leaseID: UUID,
        callerDigest: String,
        kind: IPCActionKind,
        subject: String,
        operation: String,
        parametersDigest: String?,
        now: Date? = nil
    ) throws -> CapabilityLeaseRecord {
        _ = now // wall clock is informational; expiry is enforced on the monotonic clock.
        lock.lock()
        defer { lock.unlock() }

        guard var record = leases[leaseID] else {
            throw CapabilityLeaseError.leaseNotFound(leaseID)
        }
        try validateLiveLease(&record, expectedHolder: callerDigest)

        guard !record.isPermanent, let remaining = record.remainingUses, remaining >= 1 else {
            throw CapabilityLeaseError.leaseExhausted(leaseID)
        }

        let normalizedSubject = subject.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedSubject.isEmpty, !operation.isEmpty else {
            throw CapabilityLeaseError.invalidRequest("Action subject and operation are required.")
        }

        // Fail closed: the operation must be listed explicitly (case-sensitive exact match), and a lease bound to a
        // parameters digest requires the caller to present exactly that digest.
        func digestMatches(_ bound: String?) -> Bool {
            guard let bound else { return true }
            guard let presented = parametersDigest else { return false }
            return presented.lowercased() == bound.lowercased()
        }
        let permitted = record.allowedActions.contains { action in
            switch (kind, action) {
            case let (.macUIApp, .uiApp(bundleIDs, operations, boundDigest)):
                return bundleIDs.contains { $0.lowercased() == normalizedSubject }
                    && operations.contains(operation)
                    && digestMatches(boundDigest)
            case let (.agentTool, .agentTool(tools, operations, boundDigest)):
                return tools.contains { $0.lowercased() == normalizedSubject }
                    && operations.contains(operation)
                    && digestMatches(boundDigest)
            default:
                return false
            }
        }
        guard permitted else {
            throw CapabilityLeaseError.scopeEscalation(
                "Action '\(kind.rawValue):\(subject)/\(operation)' exceeds lease scope."
            )
        }

        record.remainingUses = remaining - 1
        record.usedCount += 1
        leases[leaseID] = record
        return record
    }

    @discardableResult
    public func revokeLease(
        leaseID: UUID,
        callerDigest: String? = nil,
        reason: String = "owner_revoked"
    ) throws -> [UUID] {
        lock.lock()
        defer { lock.unlock() }

        guard let target = leases[leaseID] else {
            throw CapabilityLeaseError.leaseNotFound(leaseID)
        }
        if let callerDigest {
            var authorized = (target.holderDigest == callerDigest)
            var cursorParent = target.parentLeaseID
            while !authorized, let pid = cursorParent, let ancestor = leases[pid] {
                if ancestor.holderDigest == callerDigest {
                    authorized = true
                    break
                }
                cursorParent = ancestor.parentLeaseID
            }
            guard authorized else {
                throw CapabilityLeaseError.callerIdentityMismatch
            }
        }

        let wallNow = nowWall()
        var queue = [leaseID]
        var revoked: [UUID] = []
        var visited = Set<UUID>()
        var touchedPermanent = false
        while !queue.isEmpty {
            let current = queue.removeFirst()
            guard !visited.contains(current), var rec = leases[current] else { continue }
            visited.insert(current)
            if rec.revokedAt == nil {
                rec.revokedAt = wallNow
                rec.revocationReason = reason
                leases[current] = rec
                if rec.isPermanent { touchedPermanent = true }
            }
            revoked.append(current)
            queue.append(contentsOf: rec.childLeaseIDs)
        }
        if touchedPermanent {
            try? persistActivePermanentLeasesLocked()
        }
        return revoked
    }

    /// Revokes live leases. Pass `includePermanent: false` on transient vault locks so standing permanent
    /// leases survive screen lock / restart; explicit owner revocation passes `includePermanent: true`.
    @discardableResult
    public func revokeAll(
        reason: String = "mac_locked",
        now: Date? = nil,
        includePermanent: Bool = true
    ) -> Int {
        revokeMatching(reason: reason, now: now) { record in
            includePermanent || !record.isPermanent
        }
    }

    /// Revokes ONLY leases that contain a `.uiApp` action. Secret, CLI and HTTP leases stay untouched.
    @discardableResult
    public func revokeUIAppLeases(reason: String = "ui_leases_revoked", now: Date? = nil) -> Int {
        revokeMatching(reason: reason, now: now) { record in
            record.allowedActions.contains { action in
                if case .uiApp = action { return true }
                return false
            }
        }
    }

    private func revokeMatching(
        reason: String,
        now: Date?,
        where predicate: (CapabilityLeaseRecord) -> Bool
    ) -> Int {
        lock.lock()
        defer { lock.unlock() }
        let wallNow = now ?? nowWall()
        let monoNow = nowMonotonic()
        var count = 0
        var touchedPermanent = false
        for id in Array(leases.keys) {
            if var rec = leases[id], rec.revokedAt == nil, predicate(rec) {
                // Count only leases that were still usable right before revocation.
                if isUsableLocked(rec, monoNow: monoNow) {
                    count += 1
                }
                rec.revokedAt = wallNow
                rec.revocationReason = reason
                leases[id] = rec
                if rec.isPermanent { touchedPermanent = true }
            }
        }
        if touchedPermanent {
            try? persistActivePermanentLeasesLocked()
        }
        return count
    }

    public func activeCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        let monoNow = nowMonotonic()
        return leases.values.filter { isUsableLocked($0, monoNow: monoNow) }.count
    }

    /// Returns all currently active (unrevoked, unexpired, unexhausted) leases, permanent leases first.
    public func activeLeases() -> [CapabilityLeaseRecord] {
        lock.lock()
        defer { lock.unlock() }
        let monoNow = nowMonotonic()
        return leases.values
            .filter { isUsableLocked($0, monoNow: monoNow) }
            .sorted { lhs, rhs in
                if lhs.isPermanent != rhs.isPermanent { return lhs.isPermanent }
                return lhs.createdAt > rhs.createdAt
            }
    }

    public func lease(id: UUID) -> CapabilityLeaseRecord? {
        lock.lock()
        defer { lock.unlock() }
        return leases[id]
    }

    private func isUsableLocked(_ record: CapabilityLeaseRecord, monoNow: ContinuousClock.Instant) -> Bool {
        guard record.revokedAt == nil else { return false }
        if record.isPermanent { return true }
        guard let remaining = record.remainingUses, remaining > 0,
              let deadline = record.monotonicDeadline else {
            return false
        }
        return monoNow < deadline
    }

    private func persistActivePermanentLeasesLocked() throws {
        guard let persistence else { return }
        let items = leases.values
            .filter { $0.isPermanent && $0.revokedAt == nil }
            .sorted { $0.createdAt < $1.createdAt }
            .map { rec in
                PersistedPermanentLease(
                    id: rec.id,
                    keys: rec.allowedKeys.sorted(),
                    allowedActions: rec.allowedActions,
                    holderDigest: rec.holderDigest,
                    maxDepth: rec.maxDepth,
                    createdAt: rec.createdAt,
                    usedCount: rec.usedCount,
                    callerProcess: rec.callerProcess,
                    reason: rec.reason
                )
            }
        try persistence.save(items)
    }

    private func validateLiveLease(_ record: inout CapabilityLeaseRecord, expectedHolder: String) throws {
        if record.revokedAt != nil || hasRevokedAncestor(record.parentLeaseID) {
            throw CapabilityLeaseError.leaseRevoked(record.id)
        }
        guard record.holderDigest == expectedHolder else {
            throw CapabilityLeaseError.callerIdentityMismatch
        }
        if let deadline = record.monotonicDeadline {
            guard nowMonotonic() < deadline else {
                throw CapabilityLeaseError.leaseExpired(record.id)
            }
        }
    }

    private func hasRevokedAncestor(_ parentID: UUID?) -> Bool {
        var cursor = parentID
        var visited = Set<UUID>()
        while let id = cursor, !visited.contains(id) {
            visited.insert(id)
            guard let rec = leases[id] else { break }
            if rec.revokedAt != nil { return true }
            cursor = rec.parentLeaseID
        }
        return false
    }

    private func isActionSubset(child: CapabilityActionKind, allowedByAnyOf parents: [CapabilityActionKind]) -> Bool {
        parents.contains { parent in
            switch (child, parent) {
            case let (.exec(cBins, cShell), .exec(pBins, pShell)):
                if cShell && !pShell { return false }
                if pBins.isEmpty { return true }
                guard !cBins.isEmpty else { return false }
                let normalizedParent = Set(pBins.map {
                    URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL.path
                })
                return cBins.allSatisfy { bin in
                    let norm = URL(fileURLWithPath: bin).resolvingSymlinksInPath().standardizedFileURL.path
                    return pBins.contains(bin) || normalizedParent.contains(norm)
                }

            case let (.httpProxy(cDoms, cMethods, cPaths), .httpProxy(pDoms, pMethods, pPaths)):
                let domOK = !cDoms.isEmpty && cDoms.allSatisfy { cd in
                    pDoms.contains { Self.domainMatches(candidate: cd.lowercased(), rule: $0) }
                }
                let methodOK = pMethods.isEmpty || (!cMethods.isEmpty && cMethods.allSatisfy { cm in
                    pMethods.contains { $0.uppercased() == cm.uppercased() }
                })
                let pathOK = pPaths.isEmpty || (!cPaths.isEmpty && cPaths.allSatisfy { cp in
                    pPaths.contains { cp.hasPrefix($0) }
                })
                return domOK && methodOK && pathOK

            case let (.webLogin(cDoms), .webLogin(pDoms)):
                return !cDoms.isEmpty && cDoms.allSatisfy { cd in
                    pDoms.contains { Self.domainMatches(candidate: cd.lowercased(), rule: $0) }
                }

            case let (.webRequest(cDoms), .webRequest(pDoms)):
                return !cDoms.isEmpty && cDoms.allSatisfy { cd in
                    pDoms.contains { Self.domainMatches(candidate: cd.lowercased(), rule: $0) }
                }

            default:
                return false
            }
        }
    }

    public static func domainMatches(candidate: String, rule: String) -> Bool {
        let host = candidate.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let ruleNorm = rule.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !ruleNorm.isEmpty else { return false }
        if ruleNorm.hasPrefix(".") {
            let suffix = String(ruleNorm.dropFirst())
            return host == suffix || host.hasSuffix(ruleNorm)
        }
        return host == ruleNorm || host.hasSuffix("." + ruleNorm)
    }
}

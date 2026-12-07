#if os(macOS)
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage

/// Represents a live pending agent/CLI approval card displayed in `KCSecretMac`.
public struct PendingApprovalItem: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let request: ApprovalRequest

    public init(request: ApprovalRequest) {
        self.id = request.id
        self.request = request
    }
}

/// User choice on a real-time agent approval card.
public enum ApprovalCardAction: Equatable, Sendable {
    /// [Touch ID로 승인] — approves this request once (no session caching).
    case approveOnce
    /// [5분간 허용] — approves and caches standard keys for 5 minutes.
    case approveWithSessionCache
    /// [거절] — denies access immediately.
    case deny
}

/// Thread-safe, testable interactive approval queue connecting `DaemonService` (background IPC thread)
/// with `KCSecretMac` UI (main thread). Handles Touch ID verification, 5-minute cache choice,
/// explicit denial, and deterministic timeouts.
public final class ApprovalQueueController: InteractiveApprovalHandler, @unchecked Sendable {
    private struct PendingSlot {
        let item: PendingApprovalItem
        let semaphore: DispatchSemaphore
        var decision: ApprovalDecision?
        var secretBytes: Data?
    }

    private let lock = NSLock()
    private var slots: [UUID: PendingSlot] = [:]
    private let localAuthenticator: any LocalAuthenticator
    private let timeoutSeconds: TimeInterval
    private var onQueueChanged: (@Sendable ([PendingApprovalItem]) -> Void)?
    private let now: @Sendable () -> Date

    public init(
        localAuthenticator: any LocalAuthenticator = SystemLocalAuthenticator(),
        timeoutSeconds: TimeInterval = 120,
        onQueueChanged: (@Sendable ([PendingApprovalItem]) -> Void)? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.localAuthenticator = localAuthenticator
        self.timeoutSeconds = timeoutSeconds
        self.onQueueChanged = onQueueChanged
        self.now = now
    }

    public func setQueueObserver(_ observer: (@Sendable ([PendingApprovalItem]) -> Void)?) {
        lock.lock()
        self.onQueueChanged = observer
        lock.unlock()
    }

    public func pendingItems() -> [PendingApprovalItem] {
        lock.lock()
        let items = slots.values.map(\.item).sorted { $0.request.createdAt < $1.request.createdAt }
        lock.unlock()
        return items
    }

    public func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision {
        var (decision, secretBytes) = requestInteractiveApprovalWithSecret(request)
        if secretBytes != nil {
            MemoryZeroizer.zeroize(&secretBytes!)
        }
        return decision
    }

    public func requestInteractiveApprovalWithSecret(
        _ request: ApprovalRequest
    ) -> (decision: ApprovalDecision, secretBytes: Data?) {
        let item = PendingApprovalItem(request: request)
        let semaphore = DispatchSemaphore(value: 0)

        lock.lock()
        slots[item.id] = PendingSlot(item: item, semaphore: semaphore, decision: nil, secretBytes: nil)
        let snapshot = slots.values.map(\.item).sorted { $0.request.createdAt < $1.request.createdAt }
        lock.unlock()

        onQueueChanged?(snapshot)

        let effectiveTimeout = min(timeoutSeconds, max(0.05, request.expiresAt.timeIntervalSinceNow))
        let waitResult = semaphore.wait(timeout: .now() + effectiveTimeout)

        lock.lock()
        var slot = slots.removeValue(forKey: item.id)
        let remaining = slots.values.map(\.item).sorted { $0.request.createdAt < $1.request.createdAt }
        lock.unlock()

        onQueueChanged?(remaining)

        if waitResult == .timedOut {
            if slot?.secretBytes != nil {
                MemoryZeroizer.zeroize(&slot!.secretBytes!)
            }
            return (.timedOut, nil)
        }
        let decision = slot?.decision ?? .denied(reason: "Approval dismissed.")
        guard decision.isApproved else {
            if slot?.secretBytes != nil {
                MemoryZeroizer.zeroize(&slot!.secretBytes!)
            }
            return (decision, nil)
        }
        return (decision, slot?.secretBytes)
    }

    /// Resolves a pending ephemeral-secret request (such as a `.hostGate` admin password prompt)
    /// directly in memory. Takes ownership of `secretBytes` and immediately zeroizes the caller's buffer.
    @discardableResult
    public func resolveWithSecret(requestID: UUID, secretBytes: inout Data) -> ApprovalDecision {
        defer { MemoryZeroizer.zeroize(&secretBytes) }

        guard !secretBytes.isEmpty else {
            return .denied(reason: "Empty secret cannot be submitted.")
        }

        lock.lock()
        guard let slot = slots[requestID] else {
            lock.unlock()
            return .timedOut
        }
        let request = slot.item.request
        lock.unlock()

        guard request.requiresEphemeralSecretInput else {
            return .denied(reason: "Request does not accept ephemeral secret submission.")
        }

        // For local host-gate admin password entry, PAM (`sudo -S -k`) verifies the submitted password
        // directly; skip redundant LAContext double-prompting on non-Touch-ID Macs.
        var ownedCopy = Data(secretBytes)
        let decision: ApprovalDecision = .approved(
            method: .localPasscode,
            cacheEligible: false,
            grantedAt: now(),
            deviceName: nil
        )

        lock.lock()
        if var activeSlot = slots[requestID] {
            if activeSlot.secretBytes != nil {
                MemoryZeroizer.zeroize(&activeSlot.secretBytes!)
            }
            activeSlot.decision = decision
            activeSlot.secretBytes = ownedCopy
            slots[requestID] = activeSlot
            activeSlot.semaphore.signal()
            lock.unlock()
            return decision
        } else {
            lock.unlock()
            MemoryZeroizer.zeroize(&ownedCopy)
            return .timedOut
        }
    }

    /// Resolves a pending approval card from the UI after verifying Touch ID / system password when approving.
    @discardableResult
    public func resolve(requestID: UUID, action: ApprovalCardAction) -> ApprovalDecision {
        lock.lock()
        guard let slot = slots[requestID] else {
            lock.unlock()
            return .timedOut
        }
        let request = slot.item.request
        lock.unlock()

        let decision: ApprovalDecision
        switch action {
        case .deny:
            decision = .denied(reason: "Denied in KCSecretMac.")
        case .approveOnce, .approveWithSessionCache:
            do {
                let method = try localAuthenticator.authenticate(reason: request.displayReason)
                let cacheEligible = (action == .approveWithSessionCache) && (request.requiredAuthLevel == .standard)
                decision = .approved(
                    method: method,
                    cacheEligible: cacheEligible,
                    grantedAt: now(),
                    deviceName: nil
                )
            } catch LocalAuthError.cancelled {
                decision = .denied(reason: LocalAuthError.cancelled.description)
            } catch LocalAuthError.unavailable(let reason) {
                decision = .unavailable(reason)
            } catch {
                decision = .denied(reason: String(describing: error))
            }
        }

        lock.lock()
        if var activeSlot = slots[requestID] {
            activeSlot.decision = decision
            slots[requestID] = activeSlot
            activeSlot.semaphore.signal()
        }
        lock.unlock()

        return decision
    }

    public func cancelPendingApproval(requestID: UUID) {
        lock.lock()
        if var activeSlot = slots[requestID] {
            if activeSlot.secretBytes != nil {
                MemoryZeroizer.zeroize(&activeSlot.secretBytes!)
                activeSlot.secretBytes = nil
            }
            activeSlot.decision = .denied(reason: "Resolved on another device.")
            slots[requestID] = activeSlot
            activeSlot.semaphore.signal()
        }
        let remaining = slots.values.filter { $0.item.id != requestID }.map(\.item).sorted { $0.request.createdAt < $1.request.createdAt }
        lock.unlock()
        onQueueChanged?(remaining)
    }
}

/// Auto-clearing clipboard helper (default 30 seconds) for one-click secret copy in `KCSecretMac`.
public final class AutoClearingClipboardManager: @unchecked Sendable {
    private let lock = NSLock()
    private var clearWorkItem: DispatchWorkItem?
    private let clearAction: @Sendable () -> Void
    private let writeAction: @Sendable (String) -> Void
    public let autoClearDelaySeconds: TimeInterval

    public init(
        autoClearDelaySeconds: TimeInterval = 30,
        writeAction: @escaping @Sendable (String) -> Void,
        clearAction: @escaping @Sendable () -> Void
    ) {
        self.autoClearDelaySeconds = autoClearDelaySeconds
        self.writeAction = writeAction
        self.clearAction = clearAction
    }

    public func copySecret(_ value: String) {
        writeAction(value)
        scheduleClear()
    }

    public func clearNow() {
        lock.lock()
        clearWorkItem?.cancel()
        clearWorkItem = nil
        lock.unlock()
        clearAction()
    }

    private func scheduleClear() {
        lock.lock()
        clearWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            self?.clearAction()
        }
        clearWorkItem = item
        lock.unlock()
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + autoClearDelaySeconds,
            execute: item
        )
    }
}
#endif

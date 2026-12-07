import Foundation
import KcSecretCrypto
import KcSecretStorage
import Observation

public enum SyncPhase: Equatable, Sendable {
    case idle
    case syncing
    case failed(String)
}

public enum SyncTrigger: Equatable, Sendable {
    case userInitiated
    case push
    case foreground
    case periodic
    case localWrite
    case launch
    case unlock
}

public struct SyncOutcome: Equatable, Sendable {
    public let uploadedCount: Int
    public let receivedCount: Int
    public let localCount: Int
    public let discoveredDevices: [DeviceKeyDescriptor]
    public let publishedSelf: Bool
    public let skippedBecauseDisabled: Bool
}

@MainActor @Observable
public final class SyncService {
    public private(set) var phase: SyncPhase = .idle
    public private(set) var lastOutcome: SyncOutcome?
    public private(set) var lastCompletedAt: Date?

    private nonisolated static let syncBlockingQueue = DispatchQueue(
        label: "io.kc-secret.sync-service.cloudkit-bridge",
        qos: .utility,
        attributes: .concurrent
    )

    private let vault: EncryptedVaultStore
    private let identity: DeviceIdentity
    private let gate: CloudKitSyncGate
    private let directory: TrustedDeviceDirectory
    private let selector: RelayTransportSelector
    private let status: StatusFeed
    private let onBeforeSync: (@Sendable () throws -> Void)?
    @ObservationIgnored var onSyncCompleted: (@MainActor () -> Void)?
    @ObservationIgnored private var requestGeneration: UInt64 = 0

    public init(
        vault: EncryptedVaultStore,
        identity: DeviceIdentity,
        gate: CloudKitSyncGate = CloudKitSyncGate(),
        trustedDirectory: TrustedDeviceDirectory,
        transportSelector: RelayTransportSelector,
        status: StatusFeed,
        onBeforeSync: (@Sendable () throws -> Void)? = nil
    ) {
        self.vault = vault
        self.identity = identity
        self.gate = gate
        self.directory = trustedDirectory
        self.selector = transportSelector
        self.status = status
        self.onBeforeSync = onBeforeSync
    }

    @discardableResult
    public func request(_ trigger: SyncTrigger, forceUploadAll: Bool = false) async throws -> SyncOutcome {
        requestGeneration &+= 1
        let generation = requestGeneration
        guard selector.isCloudKitEnabled else { return recordSkipped() }
        guard let transport = selector.activeTransport() else {
            let error = CloudKitTransportError.unavailable("CloudKit 전송 수단을 사용할 수 없습니다.")
            recordFailure(error, trigger: trigger)
            throw error
        }
        phase = .syncing

        do {
            async let directoryResult = refreshDeviceDirectory(via: transport)
            let summary = try await gate.request(forceUploadAll: forceUploadAll) { [vault, selector, onBeforeSync] force in
                guard selector.isCloudKitEnabled else { throw SyncSkipped.disabled }
                return try await Self.runBlocking {
                    try onBeforeSync?()
                    return try VaultCloudKitSyncEngine.synchronize(vault: vault, transport: transport, forceUploadAll: force)
                }
            }.get()
            guard selector.isCloudKitEnabled else { throw SyncSkipped.disabled }
            let (published, devices) = try await directoryResult
            try Task.checkCancellation()
            guard selector.isCloudKitEnabled else { throw SyncSkipped.disabled }
            let outcome = SyncOutcome(
                uploadedCount: summary.uploadedCount,
                receivedCount: summary.receivedCount,
                localCount: summary.localCount,
                discoveredDevices: devices,
                publishedSelf: published,
                skippedBecauseDisabled: false
            )
            if generation == requestGeneration {
                lastOutcome = outcome
                lastCompletedAt = Date()
                phase = .idle
                onSyncCompleted?()
            }
            if trigger == .userInitiated {
                status.post(.success, "보관함 동기화를 완료했습니다.")
            }
            return outcome
        } catch SyncSkipped.disabled {
            return recordSkipped(updateState: generation == requestGeneration)
        } catch is CancellationError {
            if generation == requestGeneration { phase = .idle }
            throw CancellationError()
        } catch {
            if generation == requestGeneration {
                recordFailure(error, trigger: trigger)
            }
            throw error
        }
    }

    private nonisolated func refreshDeviceDirectory(
        via transport: any CloudKitApprovalRelayTransport
    ) async throws -> (Bool, [DeviceKeyDescriptor]) {
        guard selector.isCloudKitEnabled else { throw SyncSkipped.disabled }
        let descriptor = try identity.descriptor()
        let published = try await directory.publishSelfIfNeeded(descriptor, via: transport)
        let localID = identity.id
        let devices = try await Self.runBlocking {
            try transport.fetchTrustedDevices().filter { $0.deviceID != localID }
        }
        return (published, devices)
    }

    private nonisolated static func runBlocking<T: Sendable>(
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            syncBlockingQueue.async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func recordSkipped(updateState: Bool = true) -> SyncOutcome {
        let outcome = SyncOutcome(
            uploadedCount: 0, receivedCount: 0, localCount: 0,
            discoveredDevices: [], publishedSelf: false, skippedBecauseDisabled: true
        )
        if updateState {
            lastOutcome = outcome
            phase = .idle
        }
        return outcome
    }

    private func recordFailure(_ error: Error, trigger: SyncTrigger) {
        let text = StatusFeed.redact(error.localizedDescription)
        phase = .failed(text)
        if trigger == .userInitiated {
            status.post(.error, "보관함 동기화 실패. \(text)")
        }
    }
}

private enum SyncSkipped: Error {
    case disabled
}

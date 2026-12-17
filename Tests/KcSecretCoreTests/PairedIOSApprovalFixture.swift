import Foundation
@testable import KcSecretCore
import KcSecretCrypto
import KcSecretDomain
@testable import KcSecretMacRuntime
import KcSecretProtocol

final class PairedIOSApprovalState: @unchecked Sendable {
    let lock = NSLock()
    var request: ApprovalRequest?
    var instant = ContinuousClock.now
    var paired = true
    var onDispatch: (@Sendable () -> Void)?
    var persistPin: (@Sendable (DesignStudioApproverPin) -> Bool)?
}

func pairedIOSFixture(
    action: RemoteApprovalAction = .approve, deviceClass: AppleDeviceClass = .iPhone,
    unpair: Bool = false, unknown: Bool = false, remote: Bool = true, registeredClass: String? = nil,
    localDecision: ApprovalAuthMethod? = nil, defaultTimeoutSeconds: TimeInterval = 0.2,
    responseDelay: TimeInterval = 0
) throws -> (DaemonService, PairedIOSApprovalState, DeviceKeyDescriptor) {
    let state = PairedIOSApprovalState()
    let key = SoftwareDeviceKeyProvider()
    let device = DeviceKeyDescriptor(
        deviceName: "Owner", publicKeyX963: try key.publicKeyX963(),
        remoteEndpoint: registeredClass.map { RemoteEndpointMetadata(deviceClass: $0) }
    )
    let arbiter = ApprovalArbiter()
    let orchestrator = HybridApprovalOrchestrator(
        arbiter: arbiter,
        pairedDevices: { state.lock.withLock { state.paired ? [device] : [] } },
        swiftailDispatcher: { envelope in
            state.lock.withLock {
                state.request = envelope.request
                if unpair { state.paired = false }
            }
            state.onDispatch?()
            if let localDecision {
                _ = arbiter.submitLocalDecision(
                    requestID: envelope.request.id,
                    decision: .approved(method: localDecision, cacheEligible: false, grantedAt: Date(), deviceName: nil)
                )
                return
            }
            let box = envelope.request.macEphemeralPublicKey.flatMap {
                try? EphemeralSecretHandoffCodec.seal(secret: "028391", recipientPublicKeyData: $0, requestID: envelope.request.id)
            }
            guard let response = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                for: envelope.request, deviceID: unknown ? UUID() : device.deviceID, deviceClass: deviceClass,
                action: box == nil ? action : .submitSecret, challengeNonce: envelope.challengeNonce,
                encryptedSecret: box, using: key
            ) else { return }
            let submit: @Sendable () -> Void = {
                if case .rejectedInvalidResponse = arbiter.submitRemoteResponse(response) {
                    // There is only one simulated responder. No later signature can win.
                    _ = arbiter.timeoutIfPending(requestID: envelope.request.id)
                }
            }
            if responseDelay > 0 {
                DispatchQueue.global().asyncAfter(deadline: .now() + responseDelay, execute: submit)
            } else {
                submit()
            }
        },
        pollInterval: 0.005, defaultTimeoutSeconds: defaultTimeoutSeconds
    )
    let daemon = DaemonService(
        store: InMemorySecretStore(),
        auditLog: AuditLogStore(fileURL: FileManager.default.temporaryDirectory.appendingPathComponent("paired-ios-\(UUID()).json")),
        remoteChannel: orchestrator,
        leaseRegistry: CapabilityLeaseRegistry(nowMonotonic: { state.lock.withLock { state.instant } }),
        settings: RemoteSecuritySettings(allowRemoteIOSUnlock: remote, allowWatchHighRiskApprovals: true),
        enableStudioPairing: { state.persistPin?($0) ?? false }
    )
    state.persistPin = { [weak daemon] pin in
        guard let daemon else { return false }
        var next = daemon.currentSettings()
        next.designStudioApproverPin = pin
        next.allowDesignStudioPairingApprovals = true
        daemon.updateSettings(next)
        return true
    }
    return (daemon, state, device)
}

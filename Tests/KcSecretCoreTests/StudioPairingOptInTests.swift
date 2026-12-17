import Foundation
import KcSecretCrypto
import KcSecretDomain
@testable import KcSecretMacRuntime
import KcSecretProtocol
import Testing

@Suite("Design Studio remote pairing opt-in")
struct StudioPairingOptInTests {
    private let digest = String(repeating: "ad", count: 32)
    private func studio(_ developerID: Bool = true) -> IPCPeerContext {
        IPCPeerContext(
            uid: getuid(), pid: getpid(), processName: "DesignWorkbenchStudio",
            signingIdentifier: "dev.oozoofrog.DesignWorkbenchStudio", teamIdentifier: "HY47J4787Q",
            isAppleGenericSigned: true, isDeveloperIDApplication: developerID
        )
    }

    private func authorize(ttl: Int = 120) -> IPCRequestEnvelope {
        IPCRequestEnvelope(method: .authorizeAction, authorizeAction: IPCAuthorizeActionRequest(
            kind: .agentTool, subject: "design-studio-window", operation: "enable_pairing_approvals",
            summary: "Design Studio · 이 Mac의 원격 페어링 요청 받기 켜기 · 이 승인 기기로 고정 · 기기 등록마다 6자리 확인 필요",
            parametersDigest: digest, onBehalfOf: "Design Studio", requestedTTLSeconds: ttl,
            requestedMaxUses: 1, risk: "strict", allowRemoteUnlock: true, preferRemoteUnlock: true
        ))
    }

    private func spend(_ lease: IPCActionAuthorizedResult) -> IPCRequestEnvelope {
        IPCRequestEnvelope(method: .consumeAction, consumeAction: IPCConsumeActionRequest(
            leaseId: lease.leaseId, kind: lease.kind, subject: lease.subject, operation: lease.operation,
            parametersDigest: lease.parametersDigest
        ))
    }

    private func pair(_ id: UUID, typed: String? = "028391") -> IPCRequestEnvelope {
        let salt = Data(repeating: 5, count: 32)
        let hash = typed.map { DesignStudioPairingConsent.commitment(salt: salt, number: $0) }
        return IPCRequestEnvelope(method: .authorizeAction, authorizeAction: IPCAuthorizeActionRequest(
            kind: .agentTool, subject: "design-studio", operation: "approve_pairing", summary: "기기 등록",
            parametersDigest: digest, onBehalfOf: "Design Studio", requestedTTLSeconds: 300, requestedMaxUses: 1,
            risk: "strict", allowRemoteUnlock: true, preferRemoteUnlock: true, requiredApproverDeviceID: id,
            confirmationSalt: salt.map { String(format: "%02x", $0) }.joined(),
            confirmationCommitment: hash?.map { String(format: "%02x", $0) }.joined()
        ))
    }

    @Test("Only consumption enables pairing, and every pairing still requires the same key and number")
    func successfulOptIn() throws {
        let (daemon, state, device) = try pairedIOSFixture()
        let peer = studio()
        let list = IPCRequestEnvelope(method: .listApproverDevices)
        #expect(!daemon.handle(authorize(), peer: studio(false)).ok)
        #expect(!daemon.handle(authorize(ttl: 300), peer: peer).ok)
        #expect(state.request == nil)
        let lease = try #require(daemon.handle(authorize(), peer: peer).actionAuthorized)
        #expect(!daemon.currentSettings().allowDesignStudioPairingApprovals)
        #expect(!daemon.handle(list, peer: peer).ok)
        #expect(daemon.handle(spend(lease), peer: peer).actionConsumed?.remainingUses == 0)
        #expect(!daemon.handle(spend(lease), peer: peer).ok)
        let stored = try JSONDecoder().decode(RemoteSecuritySettings.self, from: JSONEncoder().encode(daemon.currentSettings()))
        #expect(stored.allowDesignStudioPairingApprovals)
        #expect(stored.designStudioApproverPin == DesignStudioApproverPin(device))
        #expect(daemon.handle(list, peer: peer).approverDevices?.map(\.deviceID) == [device.deviceID])
        #expect(!daemon.handle(pair(UUID()), peer: peer).ok)
        #expect(!daemon.handle(pair(device.deviceID, typed: nil), peer: peer).ok)
        #expect(!daemon.handle(pair(device.deviceID, typed: "000000"), peer: peer).ok)
        let registration = try #require(daemon.handle(pair(device.deviceID), peer: peer).actionAuthorized)
        #expect(daemon.handle(spend(registration), peer: peer).actionConsumed?.remainingUses == 0)
        let retry = try #require(daemon.handle(authorize(), peer: peer).actionAuthorized)
        #expect(retry.leaseId != lease.leaseId && daemon.handle(spend(retry), peer: peer).ok)
        var changed = stored
        changed.designStudioApproverPin = DesignStudioApproverPin(deviceID: device.deviceID, keySHA256: digest)
        daemon.updateSettings(changed)
        #expect(!daemon.handle(authorize(), peer: peer).ok)
        #expect(!daemon.handle(pair(device.deviceID), peer: peer).ok)
        #expect(!daemon.handle(list, peer: peer).ok)
    }

    @Test("Deny, revoke, expiry, device removal and failed persistence never enable remote pairing")
    func failedOptIn() throws {
        let peer = studio()
        let (denied, _, _) = try pairedIOSFixture(action: .deny)
        #expect(!denied.handle(authorize(), peer: peer).ok)
        for failure in ["revoke", "expire", "unpair", "save"] {
            let (daemon, state, _) = try pairedIOSFixture()
            let lease = try #require(daemon.handle(authorize(), peer: peer).actionAuthorized)
            switch failure {
            case "revoke": _ = try daemon.leaseRegistry.revokeLease(leaseID: lease.leaseId)
            case "expire": state.lock.withLock { state.instant = state.instant.advanced(by: .seconds(121)) }
            case "unpair": state.lock.withLock { state.paired = false }
            default: state.persistPin = { _ in false }
            }
            #expect(!daemon.handle(spend(lease), peer: peer).ok)
            #expect(!daemon.currentSettings().allowDesignStudioPairingApprovals)
        }
    }
}

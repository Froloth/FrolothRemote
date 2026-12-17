import Foundation
@testable import KcSecretCore
import KcSecretCrypto
import KcSecretDomain
@testable import KcSecretMacRuntime
import KcSecretProtocol
import Testing

@Suite("Cydeck live control approval")
struct CydeckLiveApprovalTests {
    private static let digest = String(repeating: "de", count: 32)
    private static let summary = "Cydeck · HIS · 내 iPhone · 15분 화면 조작 · 확인 번호 028391"

    private static func peer(id: String = "com.oozoofrog.cydeck", team: String = "HY47J4787Q",
                             developerID: Bool = true, adHoc: Bool = false, cdHash: String = "live") -> IPCPeerContext {
        IPCPeerContext(uid: getuid(), pid: getpid(), processName: "CydeckMenu", signingIdentifier: id,
                       teamIdentifier: team, cdHashHex: cdHash, isAdHoc: adHoc, isAppleGenericSigned: true,
                       isDeveloperIDApplication: developerID)
    }

    private static func authorize(
        risk: String = "strict", uses: Int = 1, ttl: Int = 120, operation: String = "share_view",
        subject: String = "cydeck-live", summary: String = Self.summary, digest: String = Self.digest,
        remote: Bool = true, kind: IPCActionKind = .agentTool
    ) -> IPCRequestEnvelope {
        IPCRequestEnvelope(method: .authorizeAction, authorizeAction: IPCAuthorizeActionRequest(
            kind: kind, subject: subject, operation: operation, summary: summary,
            parametersDigest: digest, onBehalfOf: "Cydeck", requestedTTLSeconds: ttl,
            requestedMaxUses: uses, risk: risk, allowRemoteUnlock: true, preferRemoteUnlock: remote
        ))
    }

    private static func consume(_ id: UUID, digest: String? = Self.digest, operation: String = "share_view") -> IPCRequestEnvelope {
        IPCRequestEnvelope(method: .consumeAction, consumeAction: IPCConsumeActionRequest(
            leaseId: id, kind: .agentTool, subject: "cydeck-live", operation: operation, parametersDigest: digest
        ))
    }

    @Test("Require the dedicated Developer ID, strict scope and visible six-digit confirmation before dispatch")
    func scope() throws {
        let (daemon, state, _) = try pairedIOSFixture()
        for peer in [Self.peer(developerID: false), Self.peer(team: "OTHERTEAM1"), Self.peer(adHoc: true),
                     Self.peer(id: "com.kakao.mac-cu")] {
            #expect(daemon.handle(Self.authorize(), peer: peer).error?.error == .leaseDenied)
        }
        for request in [
            Self.authorize(risk: "standard"), Self.authorize(uses: 2), Self.authorize(ttl: 121),
            Self.authorize(ttl: 0), Self.authorize(operation: "exec"), Self.authorize(subject: "other"),
            Self.authorize(summary: "Cydeck"), Self.authorize(summary: Self.summary + "7"),
            Self.authorize(summary: Self.summary.replacingOccurrences(of: "HIS", with: "HIS\nfake")),
            Self.authorize(digest: "abcd"), Self.authorize(remote: false), Self.authorize(kind: .macUIApp),
            IPCRequestEnvelope(method: .listApproverDevices), IPCRequestEnvelope(method: .listKeys),
            IPCRequestEnvelope(method: .revokeAllLeases), IPCRequestEnvelope(method: .runWithBroker)
        ] {
            #expect(daemon.handle(request, peer: Self.peer()).error?.error == .leaseDenied)
        }
        #expect(state.request == nil)
    }

    @Test("Only a currently paired iOS signer can approve one operation")
    func refused() throws {
        for (daemon, _, _) in [
            try pairedIOSFixture(action: .deny), try pairedIOSFixture(action: .approveForSession), try pairedIOSFixture(deviceClass: .mac),
            try pairedIOSFixture(deviceClass: .watch), try pairedIOSFixture(unknown: true), try pairedIOSFixture(unpair: true),
            try pairedIOSFixture(remote: false), try pairedIOSFixture(registeredClass: "mac")
        ] {
            #expect(daemon.handle(Self.authorize(), peer: Self.peer()).actionAuthorized == nil)
        }
    }

    @Test("A signed one-off grant is bound to the app, digest and action")
    func approval() throws {
        let (daemon, state, device) = try pairedIOSFixture()
        let peer = Self.peer()
        let lease = try #require(daemon.handle(Self.authorize(), peer: peer).actionAuthorized)
        #expect(lease.approvedByDeviceID == device.deviceID)
        #expect(lease.approvedByDeviceKeySHA256 == DaemonService.keySHA256(device.publicKeyX963))
        #expect(lease.remainingUses == 1 && lease.authMethod == "remote_ios_device_key")
        let request = try #require(state.request)
        #expect(request.reason == Self.summary && request.requiredAuthLevel == .strict)
        #expect(!request.allowWatchHighRiskApprovals && request.expiresAt.timeIntervalSince(request.createdAt) == 120)
        #expect(!daemon.handle(Self.consume(lease.leaseId, digest: nil), peer: peer).ok)
        #expect(!daemon.handle(Self.consume(lease.leaseId, digest: String(repeating: "00", count: 32)), peer: peer).ok)
        #expect(!daemon.handle(Self.consume(lease.leaseId, operation: "other"), peer: peer).ok)
        #expect(!daemon.handle(Self.consume(lease.leaseId), peer: Self.peer(cdHash: "another")).ok)
        #expect(daemon.handle(Self.consume(lease.leaseId), peer: peer).actionConsumed?.remainingUses == 0)
        #expect(daemon.handle(Self.consume(lease.leaseId), peer: peer).error?.error == .leaseExhausted)
    }

    @Test("An iPad's unused approval expires on the monotonic clock")
    func expiration() throws {
        let (daemon, state, _) = try pairedIOSFixture(deviceClass: .iPad)
        let lease = try #require(daemon.handle(Self.authorize(), peer: Self.peer()).actionAuthorized)
        state.lock.withLock { state.instant = state.instant.advanced(by: .seconds(121)) }
        #expect(daemon.handle(Self.consume(lease.leaseId), peer: Self.peer()).error?.error == .leaseExpired)
    }
}

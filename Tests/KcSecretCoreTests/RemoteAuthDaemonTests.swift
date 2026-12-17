import Foundation
import KcSecretCrypto
import KcSecretDomain
@testable import KcSecretMacRuntime
import KcSecretProtocol
import Testing

@Suite("Scoped RemoteSudo CLI and MCP approvals")
struct RemoteAuthDaemonTests {
    private static func peer(
        _ identifier: String = "io.remotesudo.cli", team: String = "HY47J4787Q",
        developerID: Bool = true, hardened: Bool = true, adHoc: Bool = false
    ) -> IPCPeerContext {
        IPCPeerContext(
            uid: getuid(), pid: getpid(), processName: "remote-sudo", signingIdentifier: identifier,
            teamIdentifier: team, cdHashHex: "cli", isAdHoc: adHoc, isHardenedRuntime: hardened,
            isAppleGenericSigned: true, isDeveloperIDApplication: developerID
        )
    }

    private static func intent(_ method: String = "confirm", hash: String = "ac") throws -> RemoteAuthIntent {
        try RemoteAuthIntent(
            method: method, service: "Studio", action: "기기 확인", challengeSHA256: String(repeating: hash, count: 32),
            comparisonCode: "019325", ttlSeconds: 60
        )
    }

    @Test("Restricted CLI cannot gain unrelated privileges, other clients cannot impersonate it")
    func scope() throws {
        let (daemon, state, _) = try pairedIOSFixture()
        let request = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: try Self.intent().authorization)
        for peer in [
            Self.peer("com.kakao.mac-cu"), Self.peer("com.oozoofrog.cydeck"), Self.peer("remote-sudo"),
            Self.peer(developerID: false), Self.peer(team: "OTHERTEAM1"), Self.peer(hardened: false), Self.peer(adHoc: true)
        ] {
            #expect(daemon.handle(request, peer: peer).error?.error == .leaseDenied)
        }
        let cli = Self.peer()
        #expect(daemon.handle(IPCRequestEnvelope(method: .ping), peer: cli).ok)
        #expect(!DaemonService.defaultPrivilegedActionPeerPolicy(cli))
        for method: IPCMethod in [.listApproverDevices, .revokeAllLeases] {
            #expect(daemon.handle(IPCRequestEnvelope(method: method), peer: cli).error?.error == .leaseDenied)
        }
        for subject in ["cydeck-live", "design-studio", "remote-auth", "any-tool"] {
            let other = IPCAuthorizeActionRequest(
                kind: .agentTool, subject: subject, operation: "confirm", summary: "spoofed",
                parametersDigest: String(repeating: "ab", count: 32), requestedTTLSeconds: 120, requestedMaxUses: 1,
                risk: "strict", allowRemoteUnlock: true, preferRemoteUnlock: true
            )
            let envelope = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: other)
            #expect(daemon.handle(envelope, peer: cli).error?.error == .leaseDenied)
        }
        #expect(state.request == nil)
    }

    @Test("Only the approved challenge can be consumed, once", arguments: ["sign_in", "pair_qr", "confirm", "custom"])
    func singleUse(_ method: String) throws {
        let (daemon, state, device) = try pairedIOSFixture()
        let cli = Self.peer()
        let intent = try Self.intent(method)
        let request = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: intent.authorization)
        let lease = try #require(daemon.handle(request, peer: cli).actionAuthorized)
        #expect(lease.approvedByDeviceID == device.deviceID && lease.authMethod == "remote_ios_device_key")
        #expect(lease.remainingUses == 1 && lease.parametersDigest == intent.authorization.parametersDigest)
        let approval = try #require(state.request)
        #expect(approval.requiredAuthLevel == .strict && approval.reason == intent.authorization.summary)
        #expect(!approval.allowWatchHighRiskApprovals && approval.expiresAt.timeIntervalSince(approval.createdAt) == 60)
        let other = try Self.intent(method, hash: "bc")
        let changed = IPCRequestEnvelope(method: .consumeAction, consumeAction: other.consumption(leaseID: lease.leaseId))
        #expect(!daemon.handle(changed, peer: cli).ok)
        let spend = IPCRequestEnvelope(method: .consumeAction, consumeAction: intent.consumption(leaseID: lease.leaseId))
        #expect(!daemon.handle(spend, peer: Self.peer("com.kakao.mac-cu")).ok)
        #expect(daemon.handle(spend, peer: cli).actionConsumed?.remainingUses == 0)
        #expect(daemon.handle(spend, peer: cli).error?.error == .leaseExhausted)
    }

    @Test("No local, cached, session, non-iOS, unpaired or disabled approvals")
    func denied() throws {
        let request = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: try Self.intent().authorization)
        for (daemon, _, _) in [
            try pairedIOSFixture(localDecision: .localBiometrics), try pairedIOSFixture(localDecision: .cachedSession),
            try pairedIOSFixture(localDecision: .remoteIOSDeviceKey), try pairedIOSFixture(action: .approveForSession),
            try pairedIOSFixture(action: .deny), try pairedIOSFixture(deviceClass: .mac),
            try pairedIOSFixture(deviceClass: .watch), try pairedIOSFixture(unpair: true), try pairedIOSFixture(remote: false)
        ] {
            #expect(daemon.handle(request, peer: Self.peer()).actionAuthorized == nil)
        }
    }

    @Test("Disconnect before sign-off cancels the pending approval")
    func cancel() throws {
        let request = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: try Self.intent().authorization)
        let (daemon, state, _) = try pairedIOSFixture()
        state.onDispatch = { [weak daemon] in daemon?.handleClientDisconnect(request) }
        #expect(daemon.handle(request, peer: Self.peer()).actionAuthorized == nil)
        #expect(state.request != nil)
    }

    @Test("An unused grant expires at the challenge TTL")
    func expired() throws {
        let intent = try Self.intent()
        let request = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: intent.authorization)
        let (daemon, state, _) = try pairedIOSFixture()
        let lease = try #require(daemon.handle(request, peer: Self.peer()).actionAuthorized)
        state.lock.withLock { state.instant = state.instant.advanced(by: .seconds(61)) }
        let spend = IPCRequestEnvelope(method: .consumeAction, consumeAction: intent.consumption(leaseID: lease.leaseId))
        #expect(daemon.handle(spend, peer: Self.peer()).error?.error == .leaseExpired)
    }

    @Test("A delivery acknowledgment uses the signed TTL, never grants access and never logs the link")
    func deliverInvitation() throws {
        let invitation = try #require(RemoteInvitation(
            service: "Cydeck", link: "design-workbench://cydeck-live/100.64.8.9/" + String(repeating: "ab", count: 32),
            expiresAt: Date().addingTimeInterval(240)
        ))
        let request = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: invitation.authorization)
        let (daemon, state, device) = try pairedIOSFixture(defaultTimeoutSeconds: 0.01, responseDelay: 0.06)
        for peer in [Self.peer("com.kakao.mac-cu"), Self.peer("com.oozoofrog.cydeck"),
                     Self.peer(developerID: false), Self.peer(hardened: false)] {
            #expect(!daemon.handle(request, peer: peer).ok)
        }
        #expect(state.request == nil)
        let reply = daemon.handle(request, peer: Self.peer())
        let lease = try #require(reply.actionAuthorized)
        let approval = try #require(state.request)
        #expect(approval.reason == invitation.summary)
        #expect(approval.recipientID == nil && approval.commandSummary?.contains(invitation.link) == false)
        #expect(approval.expiresAt.timeIntervalSince(approval.createdAt) == 120)
        #expect(lease.approvedByDeviceID == device.deviceID && lease.remainingUses == 1)
        #expect(lease.subject == "remote-invite" && lease.operation == "deliver")
        let altered = IPCRequestEnvelope(method: .consumeAction, consumeAction: try Self.intent().consumption(leaseID: lease.leaseId))
        #expect(!daemon.handle(altered, peer: Self.peer()).ok)
        let consume = IPCRequestEnvelope(method: .consumeAction, consumeAction: invitation.consumption(leaseID: lease.leaseId))
        #expect(daemon.handle(consume, peer: Self.peer()).actionConsumed?.remainingUses == 0)
        #expect(!daemon.handle(consume, peer: Self.peer()).ok)
        #expect(!daemon.currentSettings().allowDesignStudioPairingApprovals)
    }

    @Test("A Studio invitation needs the exact configured device at dispatch and consumption")
    func studioInvitation() throws {
        let invitation = try #require(RemoteInvitation(
            service: "Design Studio",
            link: "design-workbench://remote-pair#v=1&h=office.example.ts.net&p=4749&w=30849e4e-3c2a-40c5-b9da-a434b0075aa3&s=n_Studio-01",
            expiresAt: Date().addingTimeInterval(540)
        ))
        let request = IPCRequestEnvelope(method: .authorizeAction, authorizeAction: invitation.authorization)
        let (daemon, state, device) = try pairedIOSFixture()
        var settings = daemon.currentSettings()
        #expect(!daemon.handle(request, peer: Self.peer()).ok)
        settings.allowDesignStudioPairingApprovals = true
        daemon.updateSettings(settings)
        #expect(!daemon.handle(request, peer: Self.peer()).ok)
        settings.designStudioApproverPin = DesignStudioApproverPin(
            deviceID: device.deviceID, keySHA256: String(repeating: "00", count: 32)
        )
        daemon.updateSettings(settings)
        #expect(!daemon.handle(request, peer: Self.peer()).ok)
        #expect(state.request == nil)
        settings.designStudioApproverPin = DesignStudioApproverPin(device)
        daemon.updateSettings(settings)
        let lease = try #require(daemon.handle(request, peer: Self.peer()).actionAuthorized)
        #expect(state.request?.recipientID == device.deviceID.uuidString)
        #expect(state.request?.reason == invitation.summary)
        let sent = try #require(state.request)
        let envelope = ApprovalRelayEnvelope(request: sent, challengeNonce: Data(repeating: 1, count: 32))
        #expect(RelayInboxPolicy(localDeviceID: device.deviceID).admits(envelope, now: sent.createdAt))
        let consume = IPCRequestEnvelope(method: .consumeAction, consumeAction: invitation.consumption(leaseID: lease.leaseId))
        #expect(daemon.handle(consume, peer: Self.peer()).ok)
        let pending = try #require(daemon.handle(request, peer: Self.peer()).actionAuthorized)
        let spend = IPCRequestEnvelope(method: .consumeAction, consumeAction: invitation.consumption(leaseID: pending.leaseId))
        settings.designStudioApproverPin = nil
        daemon.updateSettings(settings)
        #expect(!daemon.handle(spend, peer: Self.peer()).ok)
    }
}

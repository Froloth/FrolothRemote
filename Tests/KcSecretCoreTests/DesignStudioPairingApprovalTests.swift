import CryptoKit
import KcSecretAppCore
import Foundation
@testable import KcSecretCore
import KcSecretCrypto
@testable import KcSecretDomain
@testable import KcSecretMacRuntime
@testable import KcSecretProtocol
import Testing

/// Design Studio may ask RemoteSudo for exactly one thing: a strict, single-use `approve_pairing` consent that only
/// the iPhone it pinned can sign. Everything else fails closed.
@Suite("Design Studio pairing approval scope")
struct DesignStudioPairingApprovalTests {
    private static let digest = String(repeating: "cd", count: 32)
    /// The number the requesting device shows; only its salted commitment goes to the daemon.
    private static let number = "482913"
    private static let salt = Data((0 ..< 32).map { UInt8($0) })
    private static var saltHex: String { salt.map { String(format: "%02x", $0) }.joined() }
    private static var commitmentHex: String {
        DesignStudioPairingConsent.commitment(salt: salt, number: number).map { String(format: "%02x", $0) }.joined()
    }

    private struct Signer {
        var key: SoftwareDeviceKeyProvider
        var deviceID: UUID
        var action: RemoteApprovalAction
        var typed: String?
        var deviceClass: AppleDeviceClass = .iPhone
    }

    /// Answers every dispatched request with the given key, as a paired phone would.
    private final class Responder: @unchecked Sendable {
        let lock = NSLock()
        var orchestrator: HybridApprovalOrchestrator?
        var signer: Signer?
        var dispatched: [HybridApprovalDispatchEnvelope] = []

        func answer(_ envelope: HybridApprovalDispatchEnvelope) {
            let (orchestrator, signer) = lock.withLock { () -> (HybridApprovalOrchestrator?, Signer?) in
                dispatched.append(envelope)
                return (self.orchestrator, self.signer)
            }
            guard let orchestrator, let signer else { return }
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(30)) {
                // A stage-3 client seals the typed number to the request's one-time key.
                let box = signer.typed.flatMap { typed in
                    envelope.request.macEphemeralPublicKey.flatMap {
                        try? EphemeralSecretHandoffCodec.seal(secret: typed, recipientPublicKeyData: $0, requestID: envelope.request.id)
                    }
                }
                guard let response = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                    for: envelope.request, deviceID: signer.deviceID, deviceClass: signer.deviceClass,
                    action: signer.action, challengeNonce: envelope.challengeNonce, encryptedSecret: box, using: signer.key
                ) else { return }
                _ = orchestrator.arbiter.submitRemoteResponse(response)
            }
        }
    }

    private struct Fixture {
        let pinnedKey = SoftwareDeviceKeyProvider()
        let otherKey = SoftwareDeviceKeyProvider()
        let pinned: DeviceKeyDescriptor
        let other: DeviceKeyDescriptor
        let responder = Responder()
        let daemon: DaemonService

        init(optedIn: Bool = true, timeout: TimeInterval = 8) throws {
            pinned = DeviceKeyDescriptor(deviceName: "Owner iPhone", publicKeyX963: try pinnedKey.publicKeyX963())
            other = DeviceKeyDescriptor(deviceName: "Owner iPad", publicKeyX963: try otherKey.publicKeyX963())
            let devices = [pinned, other]
            let responder = self.responder
            let orchestrator = HybridApprovalOrchestrator(
                pairedDevices: { devices },
                swiftailDispatcher: { responder.answer($0) },
                pollInterval: 0.01,
                defaultTimeoutSeconds: timeout
            )
            responder.lock.withLock { responder.orchestrator = orchestrator }
            let auditURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("kc-ds-pairing-\(UUID().uuidString).json")
            daemon = DaemonService(
                store: InMemorySecretStore(),
                auditLog: AuditLogStore(fileURL: auditURL),
                remoteChannel: orchestrator,
                settings: RemoteSecuritySettings(allowDesignStudioPairingApprovals: optedIn),
                initiallyUnlocked: true
            )
        }

        /// Default: a current client where the owner typed the right number.
        func answerWith(
            _ key: SoftwareDeviceKeyProvider, deviceID: UUID, action: RemoteApprovalAction = .submitSecret,
            typed: String? = DesignStudioPairingApprovalTests.number, deviceClass: AppleDeviceClass = .iPhone
        ) {
            responder.lock.withLock {
                responder.signer = Signer(key: key, deviceID: deviceID, action: action, typed: typed, deviceClass: deviceClass)
            }
        }
    }

    private static func studioPeer(isAdHoc: Bool = false, team: String? = "HY47J4787Q") -> IPCPeerContext {
        IPCPeerContext(
            uid: getuid(), pid: getpid(), processName: "DesignWorkbenchStudio",
            signingIdentifier: "dev.oozoofrog.DesignWorkbenchStudio", teamIdentifier: team,
            cdHashHex: "cdhash-ds", isAdHoc: isAdHoc, isAppleGenericSigned: true
        )
    }

    private static func authorize(
        approver: UUID?, subject: String = "design-studio", operation: String = "approve_pairing",
        risk: String = "strict", uses: Int = 1, preferRemote: Bool = true,
        salt: String? = DesignStudioPairingApprovalTests.saltHex,
        commitment: String? = DesignStudioPairingApprovalTests.commitmentHex
    ) -> IPCRequestEnvelope {
        IPCRequestEnvelope(
            method: .authorizeAction,
            authorizeAction: IPCAuthorizeActionRequest(
                kind: .agentTool, subject: subject, operation: operation,
                summary: "Design Studio 페어링 승인 · 요청 기기 'Travel iPhone'",
                parametersDigest: digest, onBehalfOf: "Design Studio",
                requestedTTLSeconds: 300, requestedMaxUses: uses, risk: risk,
                allowRemoteUnlock: true, preferRemoteUnlock: preferRemote,
                requiredApproverDeviceID: approver,
                confirmationSalt: salt,
                confirmationCommitment: commitment
            )
        )
    }

    private static func consume(_ lease: UUID, digest: String? = DesignStudioPairingApprovalTests.digest) -> IPCRequestEnvelope {
        IPCRequestEnvelope(
            method: .consumeAction,
            consumeAction: IPCConsumeActionRequest(
                leaseId: lease, kind: .agentTool, subject: "design-studio", operation: "approve_pairing",
                parametersDigest: digest
            )
        )
    }

    @Test("Off by default: every Design Studio call is refused before any approval is shown (N5)")
    func offByDefault() throws {
        let fixture = try Fixture(optedIn: false)
        fixture.answerWith(fixture.pinnedKey, deviceID: fixture.pinned.deviceID)
        #expect(RemoteSecuritySettings().allowDesignStudioPairingApprovals == false)
        let decoded = try JSONDecoder().decode(RemoteSecuritySettings.self, from: Data("{}".utf8))
        #expect(decoded.allowDesignStudioPairingApprovals == false)
        for request in [Self.authorize(approver: fixture.pinned.deviceID), IPCRequestEnvelope(method: .listApproverDevices)] {
            #expect(fixture.daemon.handle(request, peer: Self.studioPeer()).error?.error == .leaseDenied)
        }
        #expect(fixture.responder.dispatched.isEmpty)
    }

    @Test("Unsigned, ad-hoc or wrong-team Design Studio and out-of-scope calls are refused (X10, X11)")
    func scopeIsPinned() throws {
        let fixture = try Fixture()
        let pinned = fixture.pinned.deviceID
        for peer in [Self.studioPeer(isAdHoc: true), Self.studioPeer(team: "OTHERTEAM1"), Self.studioPeer(team: nil)] {
            #expect(fixture.daemon.handle(Self.authorize(approver: pinned), peer: peer).error?.error == .leaseDenied)
        }
        for request in [
            Self.authorize(approver: nil),
            Self.authorize(approver: pinned, subject: "browserhub"),
            Self.authorize(approver: pinned, operation: "human_handoff"),
            Self.authorize(approver: pinned, risk: "standard"),
            Self.authorize(approver: pinned, uses: 2),
            Self.authorize(approver: pinned, preferRemote: false),
            Self.authorize(approver: pinned, salt: nil),
            Self.authorize(approver: pinned, commitment: nil),
            Self.authorize(approver: pinned, commitment: "abcd"),
            Self.consume(UUID(), digest: nil),
            IPCRequestEnvelope(method: .listKeys), IPCRequestEnvelope(method: .revokeAllLeases),
            IPCRequestEnvelope(method: .runWithBroker),
        ] {
            #expect(fixture.daemon.handle(request, peer: Self.studioPeer()).error?.error == .leaseDenied)
        }
        #expect(fixture.responder.dispatched.isEmpty)
    }

    @Test("list_approver_devices reports IDs and public-key hashes only")
    func listsApprovers() throws {
        let fixture = try Fixture()
        let listed = try #require(fixture.daemon.handle(IPCRequestEnvelope(method: .listApproverDevices), peer: Self.studioPeer()).approverDevices)
        #expect(listed.map(\.deviceID) == [fixture.pinned.deviceID, fixture.other.deviceID])
        let expected = SHA256.hash(data: fixture.pinned.publicKeyX963).map { String(format: "%02x", $0) }.joined()
        #expect(listed.first?.keySHA256 == expected)
    }

    @Test("The pinned iPhone's signature issues a single-use lease naming that device and key (A1, X8)")
    func pinnedApproverApproves() throws {
        let fixture = try Fixture()
        fixture.answerWith(fixture.pinnedKey, deviceID: fixture.pinned.deviceID)
        let response = fixture.daemon.handle(Self.authorize(approver: fixture.pinned.deviceID), peer: Self.studioPeer())
        let lease = try #require(response.actionAuthorized)
        #expect(lease.authMethod == "remote_ios_device_key")
        #expect(lease.remainingUses == 1)
        #expect(lease.approvedByDeviceID == fixture.pinned.deviceID)
        #expect(lease.approvedByDeviceKeySHA256 == DaemonService.keySHA256(fixture.pinned.publicKeyX963))
        let dispatched = try #require(fixture.responder.dispatched.first)
        #expect(dispatched.request.preferRemoteUnlock)
        // Stage 3: the relayed request asks for typed input and carries neither the number nor its commitment.
        #expect(dispatched.request.isDesignStudioPairingConsent)
        #expect(dispatched.request.requiresEphemeralSecretInput)
        #expect(dispatched.request.allowWatchHighRiskApprovals == false)
        let relayed = String(decoding: try JSONEncoder().encode(dispatched.request), as: UTF8.self)
        #expect(!relayed.contains(Self.number) && !relayed.contains(Self.commitmentHex) && !relayed.contains(Self.saltHex))
        #expect(fixture.daemon.handle(Self.consume(lease.leaseId, digest: String(repeating: "00", count: 32)), peer: Self.studioPeer()).ok == false)
        #expect(fixture.daemon.handle(Self.consume(lease.leaseId), peer: Self.studioPeer()).actionConsumed?.remainingUses == 0)
        #expect(fixture.daemon.handle(Self.consume(lease.leaseId), peer: Self.studioPeer()).error?.error == .leaseExhausted)
    }

    @Test("Another paired device's valid signature is ignored and the request times out (X13, X14)")
    func otherDeviceCannotApprove() throws {
        let fixture = try Fixture(timeout: 1)
        fixture.answerWith(fixture.otherKey, deviceID: fixture.other.deviceID)
        let response = fixture.daemon.handle(Self.authorize(approver: fixture.pinned.deviceID), peer: Self.studioPeer())
        #expect(response.ok == false)
        #expect(response.actionAuthorized == nil)
    }

    @Test("Denial from the pinned device issues nothing (A4)")
    func pinnedDeviceDenies() throws {
        let fixture = try Fixture()
        fixture.answerWith(fixture.pinnedKey, deviceID: fixture.pinned.deviceID, action: .deny)
        let response = fixture.daemon.handle(Self.authorize(approver: fixture.pinned.deviceID), peer: Self.studioPeer())
        #expect(response.ok == false)
        #expect(response.actionAuthorized == nil)
    }

    @Test("A required approver that is not paired makes the request unavailable (N3)")
    func unknownApproverUnavailable() throws {
        let fixture = try Fixture()
        fixture.answerWith(fixture.pinnedKey, deviceID: fixture.pinned.deviceID)
        let response = fixture.daemon.handle(Self.authorize(approver: UUID()), peer: Self.studioPeer())
        #expect(response.ok == false)
        #expect(fixture.responder.dispatched.isEmpty)
    }

    @Test("A different caller's process cannot spend the Design Studio lease (X9)")
    func leaseBoundToCaller() throws {
        let fixture = try Fixture()
        fixture.answerWith(fixture.pinnedKey, deviceID: fixture.pinned.deviceID)
        let lease = try #require(fixture.daemon.handle(Self.authorize(approver: fixture.pinned.deviceID), peer: Self.studioPeer()).actionAuthorized)
        let thief = IPCPeerContext(
            uid: getuid(), pid: getpid(), processName: "mac-cu", signingIdentifier: "com.kakao.mac-cu",
            teamIdentifier: "HY47J4787Q", cdHashHex: "cdhash-other", isAdHoc: false, isAppleGenericSigned: true
        )
        #expect(fixture.daemon.handle(Self.consume(lease.leaseId), peer: thief).ok == false)
        #expect(fixture.daemon.handle(Self.consume(lease.leaseId), peer: Self.studioPeer()).actionConsumed?.remainingUses == 0)
    }

    @Test("A wrong typed number, a plain or session approve (older client) and a Watch are all refused (stage 3)")
    func typedNumberIsRequired() throws {
        let cases: [(action: RemoteApprovalAction, typed: String?, device: AppleDeviceClass)] = [
            (.submitSecret, "111111", .iPhone),
            (.submitSecret, "48291", .iPhone),
            (.submitSecret, nil, .iPhone),
            (.approve, nil, .iPhone),
            (.approveForSession, nil, .iPhone),
            (.submitSecret, DesignStudioPairingApprovalTests.number, .watch),
        ]
        for item in cases {
            let fixture = try Fixture(timeout: 1)
            fixture.answerWith(fixture.pinnedKey, deviceID: fixture.pinned.deviceID, action: item.action, typed: item.typed, deviceClass: item.device)
            let response = fixture.daemon.handle(Self.authorize(approver: fixture.pinned.deviceID), peer: Self.studioPeer())
            #expect(response.actionAuthorized == nil, "\(item.action) \(item.typed ?? "-") \(item.device)")
        }
    }

    @Test("Notifications never offer approve for Design Studio consent, and another caller cannot ask for it")
    func noShortcutPaths() throws {
        let fixture = try Fixture()
        fixture.answerWith(fixture.pinnedKey, deviceID: fixture.pinned.deviceID)
        _ = fixture.daemon.handle(Self.authorize(approver: fixture.pinned.deviceID), peer: Self.studioPeer())
        let request = try #require(fixture.responder.dispatched.first?.request)
        let presentation = ApprovalPresentation(request: request)
        for device in [AppleDeviceClass.iPhone, .iPad, .watch] {
            let actions = PushApprovalActionID.availableActions(for: presentation, deviceClass: device, settings: DeviceSettings())
            #expect(!actions.contains(.approve) && !actions.contains(.approveSession))
        }
        #expect(presentation.blockReason(deviceClass: .watch, settings: DeviceSettings()) != nil)
        #expect(DesignStudioPairingConsent.normalize("482 913") == "482913")
        #expect(DesignStudioPairingConsent.normalize("48291a") == nil)

        // A privileged non-Studio caller (CLI, agent) cannot obtain a design-studio lease in any form.
        let cli = IPCPeerContext(
            uid: getuid(), pid: getpid(), processName: "kc-secret", signingIdentifier: "dev.oozoofrog.kc-secret",
            teamIdentifier: "HY47J4787Q", cdHashHex: "cdhash-cli", isAdHoc: false, isAppleGenericSigned: true
        )
        for envelope in [Self.authorize(approver: nil, commitment: nil), Self.authorize(approver: nil), Self.authorize(approver: fixture.pinned.deviceID, operation: "exec_tool")] {
            #expect(fixture.daemon.handle(envelope, peer: cli).actionAuthorized == nil)
        }
    }
}

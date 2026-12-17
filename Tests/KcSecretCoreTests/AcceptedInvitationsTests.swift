import Foundation
import KcSecretAppCore
import KcSecretProtocol
import Testing

@Suite("Approved invitation launch and recovery")
struct AcceptedInvitationsTests {
    let phone = UUID()
    let now = Date(timeIntervalSince1970: 1_812_345_678)
    let link = "design-workbench://remote-pair#v=1&h=studio.example.ts.net&p=4749&w=02387249-bea4-40bb-91d4-b9a59c303acf&s=phone"
    let suffix = "100.64.1.2/" + String(repeating: "a", count: 64)

    private func envelope(_ address: String? = nil) throws -> ApprovalRelayEnvelope {
        let invite = try #require(RemoteInvitation(service: "Design Studio", link: address ?? link,
            expiresAt: now.addingTimeInterval(240), now: now))
        let request = ApprovalRequest(keys: [], action: "agent_tool", domain: RemoteInvitation.subject,
            reason: invite.summary, requiredAuthLevel: .strict, recipientID: phone.uuidString,
            leaseScopeDigest: invite.authorization.leaseScopeDigest, createdAt: now, timeoutSeconds: 120)
        return ApprovalRelayEnvelope(request: request, challengeNonce: Data(repeating: 42, count: 32))
    }

    @Test func invitationMustMatchScopeSignedByExistingMac() throws {
        let sample = try envelope()
        let r = sample.request
        let reason = try #require(r.reason)
        let invite = try #require(RemoteInvitation(summary: reason, now: now))
        // Fixed vector for the original Mac daemon's UTF-8 lease scope format.
        #expect(r.leaseScopeDigest == "0b6bfd24386c6b43b86277764f0fcc6158cd7dc1ad71833f97b8a12568d5b4b9")
        let policy = RelayInboxPolicy(localDeviceID: phone)
        #expect(policy.admits(sample, now: now))
        let changedLink = link.replacingOccurrences(of: "studio.example", with: "elsewhere.example")
        let other = try #require(RemoteInvitation(service: invite.service, link: changedLink,
            expiresAt: invite.expiresAt, now: now))
        let later = try #require(RemoteInvitation(service: invite.service, link: invite.link,
            expiresAt: invite.expiresAt.addingTimeInterval(1), now: now))
        func replacing(_ replacement: RemoteInvitation, scope: String?) -> ApprovalRelayEnvelope {
            let request = ApprovalRequest(id: r.id, keys: [], action: r.action, domain: r.domain,
                reason: replacement.summary, requiredAuthLevel: .strict, recipientID: phone.uuidString,
                leaseScopeDigest: scope, createdAt: now, timeoutSeconds: 120)
            return ApprovalRelayEnvelope(request: request, challengeNonce: sample.challengeNonce)
        }
        for item in [replacing(invite, scope: nil), replacing(other, scope: r.leaseScopeDigest),
                     replacing(later, scope: r.leaseScopeDigest)] {
            #expect(!policy.admits(item, now: now))
            var list = AcceptedInvitations()
            list.record(item, localDeviceID: phone, action: .approve, committed: true, now: now)
            #expect(list.entries.isEmpty)
        }
        let swapped = replacing(other, scope: other.authorization.leaseScopeDigest)
        let selected = PushApprovalHandoff(envelope: sample, action: .approve, createdAt: now)
        #expect(!selected.matches(swapped, now: now))
    }

    @Test func onlyFreshStoredNotificationCanSelectTheOriginalRequest() throws {
        let item = try envelope()
        let selection = PushApprovalHandoff(envelope: item, action: .approve, createdAt: now)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let stored = try decoder.decode(PushApprovalHandoff.self, from: encoder.encode(selection))
        #expect(stored.matches(item, now: now))
        #expect(!stored.matches(item, now: now.addingTimeInterval(46)))
        #expect(!stored.matches(item, now: now.addingTimeInterval(-10)))
        let replay = ApprovalRelayEnvelope(request: item.request, challengeNonce: Data(repeating: 12, count: 32))
        #expect(!stored.matches(replay, now: now))
        let url = try #require(selection.url())
        let route = try #require(PushApprovalHandoff(url: url, now: now))
        #expect(route.action == selection.action && route.requestID == selection.requestID)
        #expect(!route.matches(item, now: now))
    }

    @Test func lateForegroundRetainsOnlyManualRetry() throws {
        let item = try envelope()
        var list = AcceptedInvitations()
        list.record(item, localDeviceID: phone, action: .approve, committed: true, now: now)
        let open = list.takeAutomaticOpen(isActive: true, now: now.addingTimeInterval(11))
        #expect(open == nil)
        #expect(list.entries.first?.invitation.opensStudio == true)
    }

    @Test func openOnlyOnceEvenAfterNotificationReplayAndForeground() throws {
        let item = try envelope()
        var list = AcceptedInvitations()
        list.record(item, localDeviceID: phone, action: .approve, committed: true, now: now)
        let queued = list.takeAutomaticOpen(isActive: false, now: now)
        #expect(queued == nil)
        let open = list.takeAutomaticOpen(isActive: true, now: now.addingTimeInterval(0.4))
        #expect(open?.invitation.link == link)
        list.record(item, localDeviceID: phone, action: .approve, committed: true, now: now.addingTimeInterval(1))
        let repeatOpen = list.takeAutomaticOpen(isActive: true, now: now.addingTimeInterval(2))
        #expect(repeatOpen == nil)
        list.prune(at: now.addingTimeInterval(125))
        #expect(list.entries.count == 1)
        list.prune(at: now.addingTimeInterval(240))
        #expect(list.entries.isEmpty)
    }

    @Test func denialLostRaceWrongRecipientAndExpiryNeverLaunch() throws {
        let item = try envelope()
        var list = AcceptedInvitations()
        list.record(item, localDeviceID: phone, action: .deny, committed: true, now: now)
        list.record(item, localDeviceID: phone, action: .approve, committed: false, now: now)
        list.record(item, localDeviceID: UUID(), action: .approve, committed: true, now: now)
        list.record(item, localDeviceID: phone, action: .approveForSession, committed: true, now: now)
        list.record(item, localDeviceID: phone, action: .approve, committed: true, now: now.addingTimeInterval(120))
        #expect(list.entries.isEmpty)
        let open = list.takeAutomaticOpen(isActive: true, now: now)
        #expect(open == nil)
    }

    @Test func manualOnlyForUnsupportedSchemesAndAfterBackground() throws {
        var list = AcceptedInvitations()
        let generic = try envelope("other-app://connect/" + suffix)
        list.record(generic, localDeviceID: phone, action: .approve, committed: true, now: now)
        let genericOpen = list.takeAutomaticOpen(isActive: true, now: now)
        #expect(genericOpen == nil)
        #expect(list.entries.first?.invitation.opensStudio == false)
        let item = try envelope()
        list.record(item, localDeviceID: phone, action: .approve, committed: true, now: now)
        list.cancelAutomaticOpen()
        let afterBackground = list.takeAutomaticOpen(isActive: true, now: now)
        #expect(afterBackground == nil)
        #expect(list.entries.first?.id == item.request.id)
        list.remove(item.request.id)
        #expect(list.entries.map(\.id) == [generic.request.id])
    }

    @Test func cydeckLaunchAndNotificationUsePairedPhoneIdentity() throws {
        let item = try envelope("design-workbench://cydeck-live/" + suffix)
        let actions = PushApprovalActionID.availableActions(for: ApprovalPresentation(request: item.request),
            deviceClass: .iPhone, settings: DeviceSettings(), fidoPasskeyAvailable: true)
        #expect(actions == [.approve, .deny])
        var list = AcceptedInvitations()
        list.record(item, localDeviceID: phone, action: .approve, committed: true, now: now)
        let open = list.takeAutomaticOpen(isActive: true, now: now)
        #expect(open?.invitation.link == "design-workbench://cydeck-live/" + suffix)
    }
}

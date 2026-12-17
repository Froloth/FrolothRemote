import Foundation
import KcSecretProtocol
import Testing

@Suite("Shared Mac and iPhone public invitation parser")
struct RemoteInvitationTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let studio = "design-workbench://remote-pair#v=1&h=office.example.ts.net&p=4749&w=30849e4e-3c2a-40c5-b9da-a434b0075aa3&s=n_Studio-01"
    private let live = "design-workbench://cydeck-live/100.64.8.9/" + String(repeating: "ab", count: 32)

    @Test func reasonRoundTripsExactlyAndExpires() throws {
        for (name, link, seconds) in [("Design Studio", studio, 600.0), ("Cydeck", live, 300.0)] {
            let until = now.addingTimeInterval(seconds)
            let offered = try #require(RemoteInvitation(service: name, link: link, expiresAt: until, now: now))
            #expect(offered.isStudioPairing == (link == studio))
            #expect(offered.summary.components(separatedBy: "\n") == [
                "\(name) 페어링 초대 · 등록은 별도 승인 · 만료 \(Int(until.timeIntervalSince1970))", link,
            ])
            #expect(RemoteInvitation(summary: offered.authorization.summary, now: now) == offered)
            #expect(RemoteInvitation(summary: offered.summary, now: until) == nil)
            #expect(RemoteInvitation(service: name, link: link, expiresAt: until.addingTimeInterval(1), now: now) == nil)
            #expect(!String(describing: offered).contains(link))
            #expect(!String(reflecting: offered).contains(link))
            for invalid in [offered.summary + "\n", offered.summary + " ", offered.summary + "\n" + link,
                            "other\n" + offered.summary, offered.summary.replacingOccurrences(of: "등록은 별도 승인", with: "등록됨")] {
                #expect(RemoteInvitation(summary: invalid, now: now) == nil)
            }
        }
    }

    @Test func invalidRoutesNeverAppearOnPhone() throws {
        let expiry = now.addingTimeInterval(60)
        let links = [
            live + "?x=1", live + "#extra", live + "/path", live.replacingOccurrences(of: "100.64", with: "127.0"),
            live.replacingOccurrences(of: "cydeck-live", with: "remote-pair"),
            live.replacingOccurrences(of: "design-workbench", with: "https"),
            live.replacingOccurrences(of: "design-workbench", with: "shortcuts"),
            live.replacingOccurrences(of: "cydeck-live", with: "name@host"),
            live.replacingOccurrences(of: "cydeck-live", with: "name:1234"),
            studio + "&w=duplicate", studio + "&token=extra", studio + "\n" + live,
            studio.replacingOccurrences(of: "ts.net", with: "ts.net.example"),
            studio.replacingOccurrences(of: "4749", with: "4751"),
            studio.replacingOccurrences(of: "&s=n_Studio-01", with: ""),
        ]
        for link in links {
            #expect(RemoteInvitation(service: "Service", link: link, expiresAt: expiry, now: now) == nil)
        }
        for name in ["", "a\nb", "a · b", "https://example.org", String(repeating: "x", count: 41)] {
            #expect(RemoteInvitation(service: name, link: live, expiresAt: expiry, now: now) == nil)
        }
    }

    @Test func strictOneTimeDeliveryBindsEveryField() throws {
        let expiry = Date().addingTimeInterval(180)
        let first = try #require(RemoteInvitation(service: "Cydeck", link: live, expiresAt: expiry))
        let other = try #require(RemoteInvitation(service: "Other", link: live, expiresAt: expiry))
        let grant = first.authorization
        #expect(grant.subject == "remote-invite" && grant.operation == "deliver")
        #expect(grant.kind == .agentTool && grant.risk == "strict" && grant.onBehalfOf == nil)
        #expect(grant.requestedTTLSeconds == 120 && grant.requestedMaxUses == 1)
        #expect(grant.allowRemoteUnlock && grant.preferRemoteUnlock)
        let consume = first.consumption(leaseID: UUID())
        #expect(consume.parametersDigest == grant.parametersDigest)
        #expect(other.authorization.parametersDigest != grant.parametersDigest)
        #expect(RemoteInvitation.permits(.init(method: .authorizeAction, authorizeAction: grant)))
        #expect(RemoteInvitation.permits(.init(method: .consumeAction, consumeAction: consume)))
        let changed = IPCAuthorizeActionRequest(kind: .agentTool, subject: grant.subject, operation: "deliver",
                                                 summary: other.summary, parametersDigest: grant.parametersDigest,
                                                 requestedTTLSeconds: 120, requestedMaxUses: 1, risk: "strict",
                                                 allowRemoteUnlock: true, preferRemoteUnlock: true)
        #expect(!RemoteInvitation.permits(.init(method: .authorizeAction, authorizeAction: changed)))
        #expect(!RemoteInvitation.permits(.init(method: .authorizeAction, authorizeAction: grant, consumeAction: consume)))
        #expect(!RemoteAuthIntent.permits(.init(method: .authorizeAction, authorizeAction: grant)))
    }
}

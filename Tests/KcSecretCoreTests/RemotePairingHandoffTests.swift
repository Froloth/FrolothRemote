#if os(macOS)
import Darwin
import Foundation
import KcSecretProtocol
@testable import KcSecretMacRuntime
import Testing

@Suite("Pairing invitation transport without authorization")
struct RemotePairingHandoffTests {
    private final class Fixture {
        let root: URL
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let ticket = String(repeating: "ab", count: 32)
        var config: URL { root.appending(path: "kc-secret/PairingProviders/desk.json") }
        var invite: URL { root.appending(path: "relay/invite.json") }

        init() throws {
            // Foundation may shorten /private/var to the /var symlink. Use
            // the kernel's physical path so O_NOFOLLOW_ANY stays effective.
            let physical = try #require(realpath(FileManager.default.temporaryDirectory.path, nil))
            defer { free(physical) }
            root = URL(fileURLWithPath: String(cString: physical), isDirectory: true)
                .appending(path: UUID().uuidString, directoryHint: .isDirectory)
            for folder in [config.deletingLastPathComponent(), invite.deletingLastPathComponent()] {
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
            }
            try reset()
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
            try #require(fd >= 0, "Fixture must have a symlink-free path")
            close(fd)
        }
        deinit { try? FileManager.default.removeItem(at: root) }

        func reset(route: String = "design-workbench://cydeck-live", address: String = "100.64.8.9",
                   lifetime: TimeInterval = 100, port: Int = 4751, token: String? = nil) throws {
            let provider: [String: Any] = ["service": "Cydeck", "route": route, "port": 4751,
                                           "invitation": invite.path]
            let expires = ISO8601DateFormatter().string(from: now.addingTimeInterval(lifetime))
            let invitation: [String: Any] = ["ticket": token ?? ticket, "host": address, "port": port, "expiresAt": expires]
            for (file, contents) in [(config, provider), (invite, invitation)] {
                try JSONSerialization.data(withJSONObject: contents).write(to: file)
                _ = chmod(file.path, 0o600)
            }
        }

        let windowID = "30849e4e-3c2a-40c5-b9da-a434b0075aa3"
        var studio: URL { root.appending(path: "design-workbench/remote-pair/status.json") }
        var link: String {
            "design-workbench://remote-pair#v=1&h=office.example.ts.net&p=4749&w=\(windowID)&s=n_Studio-01"
        }

        func studioInvitation(link request: String? = nil, port: Int = 4749, alternatePath: Bool = false,
                              age: TimeInterval = 1, lifetime: TimeInterval = 550, state: String = "running",
                              listening: Bool = true, count: Int = 0) throws {
            try FileManager.default.createDirectory(at: studio.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let source = alternatePath ? invite : studio
            let provider: [String: Any] = ["service": "Design Studio", "route": "design-workbench://remote-pair",
                                           "port": port, "invitation": source.path]
            let format = ISO8601DateFormatter()
            let window: [String: Any] = ["windowID": windowID, "requestCount": count, "requestLink": request ?? link,
                                         "expiresAt": format.string(from: now.addingTimeInterval(lifetime))]
            let status: [String: Any] = ["nodeState": state, "updatedAt": format.string(from: now.addingTimeInterval(-age)),
                                         "remotePairing": ["window": window, "listening": listening, "approverPinned": true] as [String: Any]]
            for (file, contents) in [(config, provider), (source, status)] {
                try JSONSerialization.data(withJSONObject: contents).write(to: file, options: .atomic)
                _ = chmod(file.path, 0o600)
            }
        }

        func reject(_ provider: String = "desk") {
            #expect(throws: RemotePairingHandoff.Failure.unavailable) {
                _ = try RemotePairingHandoff.send(provider: provider, support: self.root, now: self.now) { _ in
                    Issue.record("Unvalidated input reached the transport")
                    return [:]
                }
            }
        }
    }

    @Test func onlyTheConfiguredRouteIsDeliveredAndReceiptIsRedacted() throws {
        let fixture = try Fixture()
        var sent = false
        let result = try RemotePairingHandoff.send(provider: "desk", support: fixture.root, now: fixture.now) { invitation in
            sent = true
            #expect(invitation.service == "Cydeck")
            #expect(invitation.link == "design-workbench://cydeck-live/100.64.8.9/" + fixture.ticket)
            #expect(!invitation.isStudioPairing)
            #expect(invitation.expiresAt == fixture.now.addingTimeInterval(100))
            return ["ok": true, "delivered": true, "approved": false, "detail": fixture.ticket]
        }
        #expect(sent)
        #expect(result as? [String: Bool] == ["ok": true, "delivered": true, "approved": false])
        let replies: [[String: Any]] = [
            [:], ["ok": true], ["ok": false], ["ok": true, "delivered": true, "approved": true],
            ["ok": true, "delivered": false, "approved": false],
        ]
        for reply in replies {
            #expect(throws: RemotePairingHandoff.Failure.unavailable) {
                _ = try RemotePairingHandoff.send(provider: "desk", support: fixture.root, now: fixture.now) { _ in reply }
            }
        }
    }

    @Test func malformedRoutesAndExpiredInvitesNeverReachTransport() throws {
        let f = try Fixture()
        for name in ["../desk", "", "a/b", "a\nb", "--anything", String(repeating: "a", count: 49)] { f.reject(name) }
        for route in ["https://open", "file://open", "javascript://open", "shortcuts://run",
                      "x-apple://open", "demo://a.b", "demo://host:44", "demo://open/", "demo://me@host",
                      "demo://open?x", "demo://open#fragment", "demo://open\n"] {
            try f.reset(route: route)
            f.reject()
        }
        for host in ["127.0.0.1", "100.63.0.3", "100.128.0.4", "100.64.2.01", "100.100.100.100", "example.org"] {
            try f.reset(address: host)
            f.reject()
        }
        for ttl in [-1.0, 0, 301] {
            try f.reset(lifetime: ttl)
            f.reject()
        }
        try f.reset(port: 80)
        f.reject()
        try f.reset(token: f.ticket.uppercased())
        f.reject()
    }

    @Test func studioDeliversOnlyTheFreshPublicWindow() throws {
        let f = try Fixture()
        try f.studioInvitation(age: 10, lifetime: 600)
        let result = try RemotePairingHandoff.send(provider: "desk", support: f.root, now: f.now) { invitation in
            #expect(invitation.service == "Design Studio")
            #expect(invitation.link == f.link)
            #expect(invitation.isStudioPairing)
            #expect(invitation.expiresAt == f.now.addingTimeInterval(600))
            return ["ok": true, "delivered": true, "approved": false]
        }
        #expect(result as? [String: Bool] == ["ok": true, "delivered": true, "approved": false])
        try f.studioInvitation(port: 4751)
        f.reject()
        try f.studioInvitation(alternatePath: true)
        f.reject()
        try f.studioInvitation(state: "stopped")
        f.reject()
        try f.studioInvitation(listening: false)
        f.reject()
        try f.studioInvitation(count: 1)
        f.reject()
        for age in [-1.0, 11] {
            try f.studioInvitation(age: age)
            f.reject()
        }
        for lifetime in [0.0, 601] {
            try f.studioInvitation(lifetime: lifetime)
            f.reject()
        }
    }

    @Test func studioRejectsReboundOrAugmentedRequests() throws {
        let f = try Fixture()
        for link in [
            f.link + "&s=second", f.link + "&offer=abc", f.link + "&h=other.ts.net",
            f.link.replacingOccurrences(of: "v=1", with: "v=2"),
            f.link.replacingOccurrences(of: f.windowID, with: UUID().uuidString),
            f.link.replacingOccurrences(of: "4749", with: "4751"),
            f.link.replacingOccurrences(of: ".ts.net", with: ".ts.net.example.org"),
            f.link.replacingOccurrences(of: "office.", with: "office.."),
            f.link.replacingOccurrences(of: "office.", with: "user@office."),
            f.link.replacingOccurrences(of: "n_Studio-01", with: "token%26data"),
            f.link.replacingOccurrences(of: "n_Studio-01", with: ""),
            f.link.replacingOccurrences(of: "#", with: "?offer=other#"),
        ] {
            try f.studioInvitation(link: link)
            f.reject()
        }
    }

    @Test func weakPermissionsAndSymlinksAreRejected() throws {
        let f = try Fixture()
        for item in [f.invite, f.config] {
            _ = chmod(item.path, 0o644)
            f.reject()
            _ = chmod(item.path, 0o600)
            let directory = item.deletingLastPathComponent()
            _ = chmod(directory.path, 0o755)
            f.reject()
            _ = chmod(directory.path, 0o700)
            let saved = item.appendingPathExtension("original")
            try FileManager.default.moveItem(at: item, to: saved)
            try FileManager.default.createSymbolicLink(at: item, withDestinationURL: saved)
            f.reject()
            try FileManager.default.removeItem(at: item)
            try FileManager.default.moveItem(at: saved, to: item)
        }
    }
}
#endif

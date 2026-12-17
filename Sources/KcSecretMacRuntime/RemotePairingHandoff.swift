#if os(macOS)
import Darwin
import Foundation
import KcSecretProtocol

/// Sends a public rendezvous, never a grant. Only a local provider file may
/// choose a route, invitation source or port. The caller names it.
public enum RemotePairingHandoff {
    public enum Failure: LocalizedError, Equatable {
        case unavailable
        public var errorDescription: String? { "Pairing invitation could not be delivered." }
    }

    private struct Provider: Decodable {
        let service: String
        let route: String
        let port: UInt16
        let invitation: String
    }

    private struct Invitation: Decodable {
        let ticket: String
        let host: String
        let port: UInt16
        let expiresAt: Date
    }

    private struct StudioStatus: Decodable {
        struct Pairing: Decodable {
            struct Window: Decodable {
                let requestCount: Int
                let expiresAt: Date
                let windowID: String
                let requestLink: String
            }
            let listening: Bool
            let window: Window
        }
        let nodeState: String
        let updatedAt: Date
        let remotePairing: Pairing
    }

    public static func send(provider: String, client: any DaemonIPCClient = UnixSocketIPCClient()) throws -> [String: Any] {
        try send(provider: provider, support: .applicationSupportDirectory, now: Date()) {
            try RemoteAuthBroker.sendInvitation($0, client: client)
        }
    }

    static func send(provider: String, client: any DaemonIPCClient, cancellation: RemoteAuthCancellation,
                     support: URL = .applicationSupportDirectory) throws -> [String: Any] {
        try cancellation.check()
        return try send(provider: provider, support: support, now: Date()) {
            try RemoteAuthBroker.sendInvitation($0, client: client, cancellation: cancellation)
        }
    }

    static func send(provider: String, support: URL, now: Date,
                     transmit: (RemoteInvitation) throws -> [String: Any]) throws -> [String: Any] {
        let invitation: RemoteInvitation
        do {
            guard provider.utf8.allSatisfy({ $0 < 128 }), provider.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9_-]{0,47}/) != nil
            else { throw Failure.unavailable }
            let file = support.appending(path: "kc-secret/PairingProviders").appending(path: provider + ".json")
            let config: Provider = try load(file, keys: ["service", "route", "port", "invitation"])
            guard config.port > 0, validPath(config.invitation) else { throw Failure.unavailable }
            invitation = try delivery(config, support: support, now: now)
        } catch {
            throw Failure.unavailable
        }
        let result = try transmit(invitation)
        guard result["ok"] as? Bool == true, result["delivered"] as? Bool == true,
              result["approved"] as? Bool == false else { throw Failure.unavailable }
        return ["ok": true, "delivered": true, "approved": false]
    }

    private static func delivery(_ config: Provider, support: URL, now: Date) throws -> RemoteInvitation {
        if config.route == RemoteInvitation.studioRoute {
            let file = support.appending(path: "design-workbench/remote-pair/status.json")
            guard config.port == 4749, config.invitation.utf8.elementsEqual(file.path.utf8) else {
                throw Failure.unavailable
            }
            let status: StudioStatus = try load(file, keys: ["nodeState", "updatedAt", "remotePairing"])
            let window = status.remotePairing.window
            guard status.nodeState == "running", (0...10).contains(now.timeIntervalSince(status.updatedAt)),
                  status.remotePairing.listening, window.requestCount == 0,
                  UUID(uuidString: window.windowID) != nil, window.requestLink.contains("&w=\(window.windowID)&s="),
                  let result = RemoteInvitation(service: config.service, link: window.requestLink,
                                                expiresAt: window.expiresAt, now: now), result.isStudioPairing
            else { throw Failure.unavailable }
            return result
        }

        let invite: Invitation = try load(URL(fileURLWithPath: config.invitation), keys: ["host", "ticket", "port", "expiresAt"])
        let link = "\(config.route)/\(invite.host)/\(invite.ticket)"
        guard invite.port == config.port, !invite.host.contains("/"), !invite.ticket.contains("/"),
              let result = RemoteInvitation(service: config.service, link: link, expiresAt: invite.expiresAt, now: now),
              !result.isStudioPairing else { throw Failure.unavailable }
        return result
    }

    private static func validPath(_ path: String) -> Bool {
        path.hasPrefix("/") && !path.contains("//")
            && !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
            && path.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil
    }

    /// Open the parent and document by descriptor. Refuse symlink components,
    /// shared directories, hard links, FIFOs, devices and oversized documents.
    private static func load<T: Decodable>(_ url: URL, keys: Set<String>) throws -> T {
        let dir = open(url.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard dir >= 0 else { throw Failure.unavailable }
        defer { close(dir) }
        var info = stat()
        guard fstat(dir, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o7777 == 0o700 else {
            throw Failure.unavailable
        }
        let file = openat(dir, url.lastPathComponent, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard file >= 0 else { throw Failure.unavailable }
        defer { close(file) }
        guard fstat(file, &info) == 0, info.st_uid == geteuid(), info.st_nlink == 1,
              info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o7777 == 0o600,
              (1...16384).contains(info.st_size) else { throw Failure.unavailable }
        var data = Data(count: Int(info.st_size))
        let count = data.withUnsafeMutableBytes { read(file, $0.baseAddress!, $0.count) }
        guard count == data.count, let fields = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(fields.keys) == keys else { throw Failure.unavailable }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(T.self, from: data)
    }
}
#endif

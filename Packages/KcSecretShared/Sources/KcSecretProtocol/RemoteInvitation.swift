import CryptoKit
import Foundation

/// A short-lived public rendezvous. Accepting delivery neither registers a
/// device nor grants the linked application permission to perform an action.
public struct RemoteInvitation: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let subject = "remote-invite"
    public static let studioRoute = "design-workbench://remote-pair"
    private static let separator = " 페어링 초대 · 등록은 별도 승인 · 만료 "

    public let service: String
    public let link: String
    public let expiresAt: Date
    public var isStudioPairing: Bool { link.hasPrefix(Self.studioRoute + "#") }
    public var opensStudio: Bool {
        isStudioPairing || link.hasPrefix("design-workbench://cydeck-live/")
    }
    public var description: String { "RemoteInvitation(redacted)" }
    public var debugDescription: String { description }

    public init?(service: String, link: String, expiresAt: Date, now: Date = Date()) {
        guard service.utf8.count <= 120,
              service.wholeMatch(of: /[A-Za-z0-9가-힣][A-Za-z0-9가-힣 ._-]{0,39}/) != nil,
              !service.hasSuffix(" "), link.utf8.count <= 512, link.utf8.allSatisfy({ $0 < 128 }) else { return nil }
        let studio = link.hasPrefix(Self.studioRoute + "#")
        guard studio ? Self.validStudioLink(link) : Self.validServiceLink(link) else { return nil }
        let seconds = expiresAt.timeIntervalSince1970.rounded(.down)
        guard (1...253402300799).contains(seconds), seconds > now.timeIntervalSince1970,
              expiresAt.timeIntervalSince(now) <= (studio ? 600 : 300) else { return nil }
        self.service = service
        self.link = link
        self.expiresAt = Date(timeIntervalSince1970: seconds)
    }

    /// The reason is exactly one descriptive line and one copyable URL.
    /// Rebuild it byte for byte before enabling any invitation UI.
    public init?(summary: String, now: Date = Date()) {
        guard summary.utf8.count <= 800 else { return nil }
        let lines = summary.components(separatedBy: "\n")
        guard lines.count == 2 else { return nil }
        let header = lines[0].components(separatedBy: Self.separator)
        guard header.count == 2, let seconds = Int64(header[1]) else { return nil }
        self.init(service: header[0], link: lines[1], expiresAt: Date(timeIntervalSince1970: Double(seconds)), now: now)
        guard self.summary.utf8.elementsEqual(summary.utf8) else { return nil }
    }

    public var summary: String {
        service + Self.separator + String(Int64(expiresAt.timeIntervalSince1970)) + "\n" + link
    }

    public var authorization: IPCAuthorizeActionRequest {
        IPCAuthorizeActionRequest(
            kind: .agentTool, subject: Self.subject, operation: "deliver", summary: summary,
            parametersDigest: digest, requestedTTLSeconds: 120, requestedMaxUses: 1, risk: "strict",
            allowRemoteUnlock: true, preferRemoteUnlock: true
        )
    }

    public func consumption(leaseID: UUID) -> IPCConsumeActionRequest {
        IPCConsumeActionRequest(leaseId: leaseID, kind: .agentTool, subject: Self.subject,
                                operation: "deliver", parametersDigest: digest)
    }

    public static func permits(_ request: IPCRequestEnvelope) -> Bool {
        switch request.method {
        case .authorizeAction:
            guard let payload = request.authorizeAction, let invitation = Self(summary: payload.summary) else { return false }
            return request == IPCRequestEnvelope(id: request.id, method: .authorizeAction,
                                                authorizeAction: invitation.authorization)
        case .consumeAction:
            guard let payload = request.consumeAction, payload.kind == .agentTool, payload.subject == subject,
                  payload.operation == "deliver", let digest = payload.parametersDigest,
                  digest.wholeMatch(of: /[0-9a-f]{64}/) != nil else { return false }
            return request == IPCRequestEnvelope(id: request.id, method: .consumeAction, consumeAction: payload)
        default: return false
        }
    }

    private var digest: String {
        SHA256.hash(data: Data("remote-invite/v1\0deliver\0\(summary)".utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    private static func validStudioLink(_ link: String) -> Bool {
        let prefix = studioRoute + "#v=1&h="
        guard link.hasPrefix(prefix) else { return false }
        let parts = link.dropFirst(prefix.count).split(separator: "&", omittingEmptySubsequences: false)
        guard parts.count == 4, parts[1] == "p=4749", parts[2].hasPrefix("w="),
              let id = UUID(uuidString: String(parts[2].dropFirst(2))),
              id.uuidString.lowercased() == parts[2].dropFirst(2).lowercased(),
              String(parts[3]).wholeMatch(of: /s=[A-Za-z0-9_-]{1,64}/) != nil,
              parts[0].utf8.count <= 253, parts[0].hasSuffix(".ts.net") else { return false }
        return parts[0].split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            String(label).wholeMatch(of: /[a-zA-Z0-9-]{1,63}/) != nil && !label.hasPrefix("-") && !label.hasSuffix("-")
        }
    }

    private static func validServiceLink(_ link: String) -> Bool {
        let pieces = link.components(separatedBy: "://")
        guard pieces.count == 2 else { return false }
        let path = pieces[1].components(separatedBy: "/")
        guard path.count == 3, validAddress(path[1]), path[2].wholeMatch(of: /[0-9a-f]{64}/) != nil else {
            return false
        }
        let route = pieces[0] + "://" + path[0]
        return route != studioRoute && validRoute(route)
    }

    private static func validAddress(_ host: String) -> Bool {
        let bytes = host.split(separator: ".", omittingEmptySubsequences: false)
        return bytes.count == 4 && bytes[0] == "100" && host != "100.100.100.100"
            && bytes.allSatisfy { part in UInt8(part).map { String($0) == part } ?? false }
            && UInt8(bytes[1]).map { (64...127).contains($0) } == true
    }

    private static func validRoute(_ route: String) -> Bool {
        let parts = route.components(separatedBy: "://")
        guard route.utf8.allSatisfy({ $0 < 128 }), parts.count == 2,
              parts[0].wholeMatch(of: /^[a-z][a-z0-9-]{1,47}$/) != nil,
              parts[1].wholeMatch(of: /^[a-z0-9][a-z0-9-]{0,62}$/) != nil,
              !parts[0].hasSuffix("-"), !parts[1].hasSuffix("-") else { return false }
        let reserved: Set<String> = [
            "http", "https", "ws", "wss", "ftp", "ftps", "file", "files", "smb", "afp", "ssh", "sftp",
            "javascript", "vbscript", "data", "blob", "about", "tel", "telprompt", "sms", "mailto",
            "facetime", "facetime-audio", "maps", "music", "photos", "calshow", "message", "messages",
            "shortcuts", "workflow", "prefs", "app-prefs", "settings", "xcode", "vnc", "rdp",
            "webcal", "news", "podcasts", "itms", "x-man-page", "shell", "siri", "wallet", "reminders",
            "safari", "safariextension", "itms-apps", "osax", "ical", "addressbook", "ibooks", "applescript",
        ]
        let scheme = parts[0]
        return !reserved.contains(scheme) && !["x-", "apple", "itms-", "com-apple", "osx-", "macappstore"]
            .contains(where: { scheme.hasPrefix($0) })
    }
}

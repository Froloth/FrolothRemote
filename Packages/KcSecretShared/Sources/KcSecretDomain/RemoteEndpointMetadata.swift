import Foundation

/// Network, RFB, and OS Screen Sharing endpoint metadata advertised by a paired Mac
/// over CloudKit trusted-device discovery or a manual pairing invite.
public struct RemoteEndpointMetadata: Codable, Equatable, Hashable, Sendable {
    public var deviceClass: String?
    public var tailscaleIPs: [String]
    public var magicDNSName: String?
    public var localHostName: String?
    public var rfbPort: UInt16
    public var macUsername: String?
    public var screenSharingEnabled: Bool?
    public var updatedAt: Date?

    public init(
        deviceClass: String? = nil,
        tailscaleIPs: [String] = [],
        magicDNSName: String? = nil,
        localHostName: String? = nil,
        rfbPort: UInt16 = RemoteHostProfile.defaultPort,
        macUsername: String? = nil,
        screenSharingEnabled: Bool? = nil,
        updatedAt: Date? = nil
    ) {
        self.deviceClass = deviceClass
        self.tailscaleIPs = tailscaleIPs
        self.magicDNSName = magicDNSName
        self.localHostName = localHostName
        self.rfbPort = rfbPort == 0 ? RemoteHostProfile.defaultPort : rfbPort
        self.macUsername = macUsername
        self.screenSharingEnabled = screenSharingEnabled
        self.updatedAt = updatedAt
    }

    enum CodingKeys: String, CodingKey {
        case deviceClass, tailscaleIPs, magicDNSName, localHostName, rfbPort
        case macUsername, screenSharingEnabled, updatedAt
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        deviceClass = try container.decodeIfPresent(String.self, forKey: .deviceClass)
        tailscaleIPs = try container.decodeIfPresent([String].self, forKey: .tailscaleIPs) ?? []
        magicDNSName = try container.decodeIfPresent(String.self, forKey: .magicDNSName)
        localHostName = try container.decodeIfPresent(String.self, forKey: .localHostName)
        let decodedPort = try container.decodeIfPresent(UInt16.self, forKey: .rfbPort) ?? RemoteHostProfile.defaultPort
        rfbPort = decodedPort == 0 ? RemoteHostProfile.defaultPort : decodedPort
        macUsername = try container.decodeIfPresent(String.self, forKey: .macUsername)
        screenSharingEnabled = try container.decodeIfPresent(Bool.self, forKey: .screenSharingEnabled)
        updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt)
    }

    public var isMac: Bool {
        deviceClass?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "mac"
    }

    /// Selects the highest-priority reachable endpoint: Tailscale IPv4 -> MagicDNS -> Tailscale IPv6 -> local hostname.
    public var preferredHost: String? {
        let cleanIPs = tailscaleIPs
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        if let ipv4 = cleanIPs.first(where: {
            let normalized = RemoteHostAddressClassifier.normalize($0)
            return RemoteHostAddressClassifier.ipv4Octets(normalized) != nil
                && RemoteHostAddressClassifier.isTailscaleHost(normalized)
        }) {
            return ipv4
        }

        if let magicDNS = magicDNSName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !magicDNS.isEmpty {
            return magicDNS
        }

        if let ipv6 = cleanIPs.first(where: {
            let normalized = RemoteHostAddressClassifier.normalize($0)
            return RemoteHostAddressClassifier.ipv6Groups(normalized) != nil
                && RemoteHostAddressClassifier.isTailscaleHost(normalized)
        }) {
            return ipv6
        }

        if let firstIP = cleanIPs.first {
            return firstIP
        }

        if let local = localHostName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !local.isEmpty {
            return local
        }

        return nil
    }

    /// Compares connectivity attributes while ignoring observation timestamp differences.
    public func isEquivalentIgnoringTimestamp(to other: RemoteEndpointMetadata) -> Bool {
        deviceClass == other.deviceClass
            && tailscaleIPs == other.tailscaleIPs
            && magicDNSName == other.magicDNSName
            && localHostName == other.localHostName
            && rfbPort == other.rfbPort
            && macUsername == other.macUsername
            && screenSharingEnabled == other.screenSharingEnabled
    }
}

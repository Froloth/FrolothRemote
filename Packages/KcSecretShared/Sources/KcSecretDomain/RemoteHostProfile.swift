import Foundation

// MARK: - Auth kind

/// RFB authentication family a remote host profile uses.
public enum RemoteAuthKind: String, Codable, CaseIterable, Identifiable, Sendable {
    /// Apple Remote Desktop (RFB security type 30, Diffie-Hellman + macOS account).
    case appleAccountARD = "ard"
    /// Classic VNC password (RFB security type 2, DES challenge; weak, legacy only).
    case vncPassword = "vnc"
    /// No RFB authentication (security type 1).
    case none = "none"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .appleAccountARD: return "Apple Account (ARD)"
        case .vncPassword: return "VNC Password"
        case .none: return "No Authentication"
        }
    }

    public var helperText: String {
        switch self {
        case .appleAccountARD:
            return "macOS user name and password over Apple Remote Desktop (RFB type 30)."
        case .vncPassword:
            return "Legacy VNC password (RFB type 2). Weak DES challenge; use only on a trusted network."
        case .none:
            return "No credentials. Use only for hosts reachable exclusively over a trusted tailnet."
        }
    }

    public var requiresUsername: Bool { self == .appleAccountARD }

    public var requiresPassword: Bool { self != .none }
}

// MARK: - Trust requirement

/// Minimum trust a client enforces before completing the RFB handshake with a host.
public enum RemoteTrustRequirement: String, Codable, CaseIterable, Identifiable, Sendable {
    /// Only accept Apple ARD (type 30) authentication.
    case strictAppleARD = "strict_ard"
    /// Accept ARD, and fall back to legacy VNC password (type 2) when offered.
    case allowLegacyVNC = "allow_legacy_vnc"
    /// Accept any security type, including unauthenticated (type 1).
    case allowUnauthenticated = "allow_unauthenticated"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .strictAppleARD: return "Strict (ARD only)"
        case .allowLegacyVNC: return "Allow legacy VNC"
        case .allowUnauthenticated: return "Allow unauthenticated"
        }
    }

    public var helperText: String {
        switch self {
        case .strictAppleARD:
            return "Refuse to connect unless the host offers Apple Remote Desktop authentication."
        case .allowLegacyVNC:
            return "Permit the weak VNC password scheme when ARD is not offered."
        case .allowUnauthenticated:
            return "Permit hosts that require no authentication. Not recommended."
        }
    }
}

// MARK: - Address classification

/// Pure-Swift classifier for Tailscale-reachable host strings (no networking, no DNS).
public enum RemoteHostAddressClassifier {
    /// `true` for Tailscale CGNAT IPv4 (`100.64.0.0/10`), Tailscale ULA IPv6
    /// (`fd7a:115c:a1e0::/48`), or MagicDNS names ending in `.ts.net`.
    public static func isTailscaleHost(_ rawHost: String) -> Bool {
        let host = normalize(rawHost)
        guard !host.isEmpty else { return false }

        if let octets = ipv4Octets(host) {
            // 100.64.0.0/10 => first octet 100, top two bits of second octet == 01 (64...127).
            return octets[0] == 100 && (octets[1] & 0xC0) == 0x40
        }
        if let groups = ipv6Groups(host) {
            return groups[0] == 0xFD7A && groups[1] == 0x115C && groups[2] == 0xA1E0
        }
        return host.hasSuffix(".ts.net")
    }

    /// Lowercases, trims whitespace, strips `[...]` brackets, an IPv6 zone id, and a trailing dot.
    static func normalize(_ rawHost: String) -> String {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasPrefix("["), host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        if let zone = host.firstIndex(of: "%") {
            host = String(host[..<zone])
        }
        if host.hasSuffix(".") {
            host.removeLast()
        }
        return host
    }

    static func ipv4Octets(_ host: String) -> [UInt8]? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [UInt8] = []
        for part in parts {
            guard !part.isEmpty, part.count <= 3, part.allSatisfy(\.isASCII), part.allSatisfy(\.isNumber),
                  let value = UInt8(part) else {
                return nil
            }
            octets.append(value)
        }
        return octets
    }

    static func ipv6Groups(_ host: String) -> [UInt16]? {
        guard host.contains(":") else { return nil }
        let halves = host.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }

        func parse(_ segment: String) -> [UInt16]? {
            if segment.isEmpty { return [] }
            var groups: [UInt16] = []
            for piece in segment.split(separator: ":", omittingEmptySubsequences: false) {
                guard !piece.isEmpty, piece.count <= 4, let value = UInt16(piece, radix: 16) else {
                    return nil
                }
                groups.append(value)
            }
            return groups
        }

        guard let head = parse(halves[0]) else { return nil }
        if halves.count == 1 {
            return head.count == 8 ? head : nil
        }
        guard let tail = parse(halves[1]), head.count + tail.count < 8 else { return nil }
        return head + Array(repeating: 0, count: 8 - head.count - tail.count) + tail
    }
}

// MARK: - Profile

/// Non-secret remote host profile. Passwords live only in a `RemoteCredentialStore`
/// (Keychain) or an `EncryptedVaultStore` record referenced by `vaultKeyName`.
public struct RemoteHostProfile: Identifiable, Codable, Hashable, Sendable {
    public static let defaultPort: UInt16 = 5900

    public var id: UUID
    public var name: String
    public var host: String
    public var port: UInt16
    public var authKind: RemoteAuthKind
    public var username: String
    public var trustRequirement: RemoteTrustRequirement
    public var requireTailscalePeer: Bool
    /// Optional binding to an `EncryptedVaultStore` key used instead of a standalone Keychain password.
    public var vaultKeyName: String?
    public var pairedDeviceID: UUID?
    public var screenSharingEnabled: Bool?
    public var lastConnectedAt: Date?
    public var lastProbeBanner: String?
    public var lastProbeSecurityTypes: [UInt8]?

    public init(
        id: UUID = UUID(),
        name: String,
        host: String,
        port: UInt16 = RemoteHostProfile.defaultPort,
        authKind: RemoteAuthKind = .appleAccountARD,
        username: String = "",
        trustRequirement: RemoteTrustRequirement = .strictAppleARD,
        requireTailscalePeer: Bool = true,
        vaultKeyName: String? = nil,
        pairedDeviceID: UUID? = nil,
        screenSharingEnabled: Bool? = nil,
        lastConnectedAt: Date? = nil,
        lastProbeBanner: String? = nil,
        lastProbeSecurityTypes: [UInt8]? = nil
    ) {
        self.id = id
        self.name = name
        self.host = host
        self.port = port
        self.authKind = authKind
        self.username = username
        self.trustRequirement = trustRequirement
        self.requireTailscalePeer = requireTailscalePeer
        self.vaultKeyName = vaultKeyName
        self.pairedDeviceID = pairedDeviceID
        self.screenSharingEnabled = screenSharingEnabled
        self.lastConnectedAt = lastConnectedAt
        self.lastProbeBanner = lastProbeBanner
        self.lastProbeSecurityTypes = lastProbeSecurityTypes
    }

    enum CodingKeys: String, CodingKey {
        case id, name, host, port, authKind, username, trustRequirement, requireTailscalePeer
        case vaultKeyName, pairedDeviceID, screenSharingEnabled, lastConnectedAt, lastProbeBanner, lastProbeSecurityTypes
    }

    /// Tolerant decoder: legacy PadVNC profiles carry only
    /// `id, name, host, port, authKind, username, lastConnectedAt`. Missing or unknown fields
    /// fall back to the most restrictive defaults (strict ARD, Tailscale peer required).
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        host = try container.decode(String.self, forKey: .host)
        name = try container.decodeIfPresent(String.self, forKey: .name) ?? host
        port = try container.decodeIfPresent(UInt16.self, forKey: .port) ?? Self.defaultPort
        authKind = (try container.decodeIfPresent(String.self, forKey: .authKind))
            .flatMap(RemoteAuthKind.init(rawValue:)) ?? .appleAccountARD
        username = try container.decodeIfPresent(String.self, forKey: .username) ?? ""
        trustRequirement = (try container.decodeIfPresent(String.self, forKey: .trustRequirement))
            .flatMap(RemoteTrustRequirement.init(rawValue:)) ?? .strictAppleARD
        requireTailscalePeer = try container.decodeIfPresent(Bool.self, forKey: .requireTailscalePeer) ?? true
        vaultKeyName = try container.decodeIfPresent(String.self, forKey: .vaultKeyName)
        pairedDeviceID = try container.decodeIfPresent(UUID.self, forKey: .pairedDeviceID)
        screenSharingEnabled = try container.decodeIfPresent(Bool.self, forKey: .screenSharingEnabled)
        lastConnectedAt = try container.decodeIfPresent(Date.self, forKey: .lastConnectedAt)
        lastProbeBanner = try container.decodeIfPresent(String.self, forKey: .lastProbeBanner)
        lastProbeSecurityTypes = try container.decodeIfPresent([UInt8].self, forKey: .lastProbeSecurityTypes)
    }

    public var displayTitle: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? host : trimmed
    }

    /// `host:port`, with IPv6 literals bracketed (`[fd7a:115c:a1e0::1]:5900`).
    public var endpointSummary: String {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains(":"), !trimmed.hasPrefix("[") {
            return "[\(trimmed)]:\(port)"
        }
        return "\(trimmed):\(port)"
    }

    public var isTailscaleHost: Bool {
        RemoteHostAddressClassifier.isTailscaleHost(host)
    }
}

// MARK: - Zero-plaintext summary

/// Metadata-only projection of a `RemoteHostProfile` for CLI `--json` and MCP tool output.
/// By construction it has no field that can carry a password.
public struct RemoteHostSummary: Codable, Equatable, Sendable {
    public let id: UUID
    public let name: String
    public let host: String
    public let port: UInt16
    public let authKind: RemoteAuthKind
    public let username: String
    public let trustRequirement: RemoteTrustRequirement
    public let requireTailscalePeer: Bool
    public let isTailscaleHost: Bool
    public let hasVaultKeyBinding: Bool
    public let vaultKeyName: String?
    public let pairedDeviceID: UUID?
    public let screenSharingEnabled: Bool?
    public let hasStoredCredential: Bool
    public let lastConnectedAt: Date?
    public let lastProbeBanner: String?
    public let lastProbeSecurityTypes: [UInt8]?

    public init(profile: RemoteHostProfile, hasStoredCredential: Bool) {
        self.id = profile.id
        self.name = profile.name
        self.host = profile.host
        self.port = profile.port
        self.authKind = profile.authKind
        self.username = profile.username
        self.trustRequirement = profile.trustRequirement
        self.requireTailscalePeer = profile.requireTailscalePeer
        self.isTailscaleHost = profile.isTailscaleHost
        self.hasVaultKeyBinding = profile.vaultKeyName != nil
        self.vaultKeyName = profile.vaultKeyName
        self.pairedDeviceID = profile.pairedDeviceID
        self.screenSharingEnabled = profile.screenSharingEnabled
        self.hasStoredCredential = hasStoredCredential
        self.lastConnectedAt = profile.lastConnectedAt
        self.lastProbeBanner = profile.lastProbeBanner
        self.lastProbeSecurityTypes = profile.lastProbeSecurityTypes
    }
}

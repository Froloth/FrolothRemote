import Foundation

/// Client-side policy deciding which RFB security types a session may negotiate.
///
/// The policy is evaluated against the security type the client *requests* (derived from its
/// configured ``RFBAuthMethod``), before the server's offer is consulted, so a client pinned to
/// Apple ARD never sends a weaker credential even if a server (or on-path attacker) offers it.
public enum RFBTrustPolicy: String, Sendable, Equatable, Hashable, Codable, CaseIterable {
    /// Permits only Apple Remote Desktop Diffie-Hellman (Type 30).
    case requireAppleARD = "require_apple_ard"
    /// Permits Apple ARD (Type 30) and legacy VNC password authentication (Type 2).
    case allowVNCAuth = "allow_vnc_auth"
    /// Permits Apple ARD (Type 30), VNC password (Type 2), and no authentication (Type 1).
    case allowUnauthenticated = "allow_unauthenticated"

    /// The default policy for new connections.
    public static let recommended: RFBTrustPolicy = .requireAppleARD

    /// Returns `true` when `securityType` may be negotiated under this policy.
    public func permits(_ securityType: RFBSecurityType) -> Bool {
        switch securityType {
        case .appleDH:
            return true
        case .vncAuthentication:
            return self == .allowVNCAuth || self == .allowUnauthenticated
        case .none:
            return self == .allowUnauthenticated
        case .invalid:
            return false
        }
    }

    /// Returns `true` when `host` is a Tailscale address:
    /// RFC 6598 CGNAT IPv4 `100.64.0.0/10`, IPv6 `fd7a:115c:a1e0::/48`, or a MagicDNS `*.ts.net` name.
    public static func isTailscaleAddress(_ host: String) -> Bool {
        var value = host.trimmingCharacters(in: .whitespaces).lowercased()
        if value.hasPrefix("["), value.hasSuffix("]") {
            value = String(value.dropFirst().dropLast())
        }
        if value.hasSuffix(".") {
            value.removeLast()
        }
        guard !value.isEmpty else { return false }

        if value.hasSuffix(".ts.net") {
            return value.count > ".ts.net".count
        }
        if value.hasPrefix("fd7a:115c:a1e0:") {
            return true
        }
        if let octets = parseIPv4(value) {
            return octets[0] == 100 && (64...127).contains(octets[1])
        }
        return false
    }

    private static func parseIPv4(_ value: String) -> [Int]? {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [Int] = []
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let octet = Int(part), octet <= 255 else {
                return nil
            }
            octets.append(octet)
        }
        return octets
    }
}

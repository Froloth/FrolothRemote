import Foundation

/// Authentication strictness required when accessing a secret.
public enum SecretAuthLevel: String, Equatable, Sendable, Codable {
    /// Standard keys allow short-lived session approval caching (default 5 minutes).
    case standard
    /// Strict keys bypass session cache and require fresh local or remote owner approval.
    case strict
}

/// Retention and handoff policy stored alongside a secret in Keychain or Vault metadata.
public struct SecretPolicy: Equatable, Sendable, Codable {
    public static let persistent = SecretPolicy(expiresAt: nil, oneTime: false, authLevel: .standard)

    public let expiresAt: Date?
    public let oneTime: Bool
    public let authLevel: SecretAuthLevel

    public init(
        expiresAt: Date? = nil,
        oneTime: Bool = false,
        authLevel: SecretAuthLevel = .standard
    ) {
        self.expiresAt = expiresAt
        self.oneTime = oneTime
        self.authLevel = authLevel
    }

    /// One-time secrets always enforce strict per-use approval regardless of stored `authLevel`.
    public var effectiveAuthLevel: SecretAuthLevel {
        if oneTime || authLevel == .strict {
            return .strict
        }
        return .standard
    }

    public func isExpired(asOf now: Date) -> Bool {
        guard let expiresAt else { return false }
        return now >= expiresAt
    }

    enum CodingKeys: String, CodingKey {
        case expiresAt
        case oneTime
        case authLevel
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.expiresAt = try container.decodeIfPresent(Date.self, forKey: .expiresAt)
        self.oneTime = try container.decodeIfPresent(Bool.self, forKey: .oneTime) ?? false
        self.authLevel = try container.decodeIfPresent(SecretAuthLevel.self, forKey: .authLevel) ?? .standard
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(expiresAt, forKey: .expiresAt)
        try container.encode(oneTime, forKey: .oneTime)
        if authLevel != .standard {
            try container.encode(authLevel, forKey: .authLevel)
        }
    }

    public func encodeMetadataComment() -> String? {
        guard expiresAt != nil || oneTime || authLevel != .standard else {
            return nil
        }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(self) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    public static func decodeMetadataComment(_ comment: String?) -> SecretPolicy {
        guard let comment, !comment.isEmpty, let data = comment.data(using: .utf8) else {
            return .persistent
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return (try? decoder.decode(SecretPolicy.self, from: data)) ?? .persistent
    }
}

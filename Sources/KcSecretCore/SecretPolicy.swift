import Foundation

/// Retention and handoff policy stored alongside a secret in Keychain metadata.
public struct SecretPolicy: Equatable, Sendable, Codable {
    public static let persistent = SecretPolicy(expiresAt: nil, oneTime: false)

    public let expiresAt: Date?
    public let oneTime: Bool

    public init(expiresAt: Date? = nil, oneTime: Bool = false) {
        self.expiresAt = expiresAt
        self.oneTime = oneTime
    }

    public func isExpired(asOf now: Date) -> Bool {
        guard let expiresAt else { return false }
        return now >= expiresAt
    }

    public func encodeMetadataComment() -> String? {
        guard expiresAt != nil || oneTime else {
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

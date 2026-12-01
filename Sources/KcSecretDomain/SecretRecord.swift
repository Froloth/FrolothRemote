import Foundation

/// Metadata for a vault record stored separately from its encrypted secret payload.
/// Listing, searching, and status inspection operate strictly on this metadata without decrypting secrets.
public struct SecretRecordMetadata: Equatable, Sendable, Codable {
    public let id: UUID
    public let title: String
    public let envKey: String?
    public let domain: String?
    public let username: String?
    public let tags: [String]
    public let notes: String?
    public let policy: SecretPolicy
    public let byteCount: Int
    public let maskedPreview: String
    public let version: Int
    public let createdAt: Date
    public let updatedAt: Date

    public init(
        id: UUID = UUID(),
        title: String,
        envKey: String? = nil,
        domain: String? = nil,
        username: String? = nil,
        tags: [String] = [],
        notes: String? = nil,
        policy: SecretPolicy = .persistent,
        byteCount: Int,
        maskedPreview: String,
        version: Int = 1,
        createdAt: Date,
        updatedAt: Date
    ) {
        self.id = id
        self.title = title
        self.envKey = envKey
        self.domain = domain
        self.username = username
        self.tags = tags
        self.notes = notes
        self.policy = policy
        self.byteCount = byteCount
        self.maskedPreview = maskedPreview
        self.version = version
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    public var primaryLookupName: String {
        envKey ?? title
    }

    public func toSecretMetadata() -> SecretMetadata {
        SecretMetadata(
            name: primaryLookupName,
            byteCount: byteCount,
            modifiedAt: updatedAt,
            createdAt: createdAt,
            policy: policy,
            id: id,
            title: title,
            domain: domain,
            username: username,
            tags: tags,
            notes: notes,
            maskedPreview: maskedPreview,
            version: version
        )
    }
}

/// Backward-compatible secret metadata view shared across CLI, Keychain, and Vault stores.
public struct SecretMetadata: Equatable, Sendable {
    public let name: String
    public let byteCount: Int?
    public let modifiedAt: Date?
    public let createdAt: Date?
    public let policy: SecretPolicy
    public let id: UUID?
    public let title: String?
    public let domain: String?
    public let username: String?
    public let tags: [String]
    public let notes: String?
    public let maskedPreview: String?
    public let version: Int?

    public init(
        name: String,
        byteCount: Int? = nil,
        modifiedAt: Date? = nil,
        createdAt: Date? = nil,
        policy: SecretPolicy = .persistent,
        id: UUID? = nil,
        title: String? = nil,
        domain: String? = nil,
        username: String? = nil,
        tags: [String] = [],
        notes: String? = nil,
        maskedPreview: String? = nil,
        version: Int? = nil
    ) {
        self.name = name
        self.byteCount = byteCount
        self.modifiedAt = modifiedAt
        self.createdAt = createdAt
        self.policy = policy
        self.id = id
        self.title = title
        self.domain = domain
        self.username = username
        self.tags = tags
        self.notes = notes
        self.maskedPreview = maskedPreview
        self.version = version
    }
}

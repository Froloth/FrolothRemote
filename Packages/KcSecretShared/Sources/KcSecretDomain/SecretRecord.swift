import Foundation

/// Provenance of a Vault record (native Vault entry, allowlisted Mac login.keychain-db bridge, or AutoFill import).
public enum SecretRecordOrigin: Codable, Equatable, Sendable {
    case vault
    case loginKeychainBridge(service: String, account: String, itemClass: String, lastModified: Date?)
    case autoFillImport
}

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
    public let origin: SecretRecordOrigin
    public let isDeleted: Bool
    public let lamportClock: UInt64
    public let recordChangeTag: String?
    public let kind: VaultItemKind?

    enum CodingKeys: String, CodingKey {
        case id
        case title
        case envKey
        case domain
        case username
        case tags
        case notes
        case policy
        case byteCount
        case maskedPreview
        case version
        case createdAt
        case updatedAt
        case origin
        case isDeleted
        case lamportClock
        case recordChangeTag
        case kind
    }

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
        updatedAt: Date,
        origin: SecretRecordOrigin = .vault,
        isDeleted: Bool = false,
        lamportClock: UInt64 = 1,
        recordChangeTag: String? = nil
    ) {
        self.init(
            id: id, title: title, envKey: envKey, domain: domain, username: username, tags: tags, notes: notes,
            policy: policy, byteCount: byteCount, maskedPreview: maskedPreview, version: version,
            createdAt: createdAt, updatedAt: updatedAt, origin: origin, isDeleted: isDeleted,
            lamportClock: lamportClock, recordChangeTag: recordChangeTag, kind: nil
        )
    }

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
        updatedAt: Date,
        origin: SecretRecordOrigin = .vault,
        isDeleted: Bool = false,
        lamportClock: UInt64 = 1,
        recordChangeTag: String? = nil,
        kind: VaultItemKind? = nil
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
        self.origin = origin
        self.isDeleted = isDeleted
        self.lamportClock = lamportClock
        self.recordChangeTag = recordChangeTag
        self.kind = kind
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(UUID.self, forKey: .id)
        self.title = try c.decode(String.self, forKey: .title)
        self.envKey = try c.decodeIfPresent(String.self, forKey: .envKey)
        self.domain = try c.decodeIfPresent(String.self, forKey: .domain)
        self.username = try c.decodeIfPresent(String.self, forKey: .username)
        self.tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        self.notes = try c.decodeIfPresent(String.self, forKey: .notes)
        self.policy = try c.decodeIfPresent(SecretPolicy.self, forKey: .policy) ?? .persistent
        self.byteCount = try c.decode(Int.self, forKey: .byteCount)
        self.maskedPreview = try c.decode(String.self, forKey: .maskedPreview)
        self.version = try c.decodeIfPresent(Int.self, forKey: .version) ?? 1
        self.createdAt = try c.decode(Date.self, forKey: .createdAt)
        self.updatedAt = try c.decode(Date.self, forKey: .updatedAt)
        self.origin = try c.decodeIfPresent(SecretRecordOrigin.self, forKey: .origin) ?? .vault
        self.isDeleted = try c.decodeIfPresent(Bool.self, forKey: .isDeleted) ?? false
        self.lamportClock = try c.decodeIfPresent(UInt64.self, forKey: .lamportClock) ?? UInt64(max(1, self.version))
        self.recordChangeTag = try c.decodeIfPresent(String.self, forKey: .recordChangeTag)
        self.kind = try c.decodeIfPresent(VaultItemKind.self, forKey: .kind)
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

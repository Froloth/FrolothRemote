import Foundation

public enum VaultItemKind: String, Codable, CaseIterable, Sendable, Equatable {
    case personal
    case apiKey
    case webLogin

    public var title: String {
        switch self {
        case .personal: "개인 비밀"
        case .apiKey: "API 키"
        case .webLogin: "웹 로그인"
        }
    }

    public var systemImage: String {
        switch self {
        case .personal: "lock.doc"
        case .apiKey: "key"
        case .webLogin: "globe"
        }
    }

    public static func infer(from record: SecretRecordMetadata) -> Self {
        if let kind = record.kind { return kind }
        if record.domain?.isEmpty == false { return .webLogin }
        if record.envKey?.isEmpty == false { return .apiKey }
        return .personal
    }
}

public struct VaultRecordQuery: Equatable, Sendable {
    public var text: String
    public var tag: String?
    public var kind: VaultItemKind?

    public init(text: String = "", tag: String? = nil, kind: VaultItemKind? = nil) {
        self.text = text
        self.tag = tag
        self.kind = kind
    }

    public func matches(_ record: SecretRecordMetadata) -> Bool {
        if let kind, VaultItemKind.infer(from: record) != kind { return false }
        if let tag, !record.tags.contains(where: { $0.caseInsensitiveCompare(tag) == .orderedSame }) {
            return false
        }
        let needle = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !needle.isEmpty else { return true }
        let fields = [record.title, record.envKey, record.domain, record.username, record.notes]
        return fields.compactMap { $0 }.contains { $0.lowercased().contains(needle) }
            || record.tags.contains { $0.lowercased().contains(needle) }
    }
}

public enum ExpiryEditMode: Equatable, Sendable {
    case keepExisting
    case setTTLMinutes(Int)
    case clear
}

public enum SecretDraftError: LocalizedError, Equatable {
    case missingTitle
    case invalidTTL

    public var errorDescription: String? {
        switch self {
        case .missingTitle: "제목 또는 환경 변수 이름을 입력하세요."
        case .invalidTTL: "만료 시간은 1분 이상이어야 합니다."
        }
    }
}

public struct SecretDraft: Equatable, Sendable {
    public var title: String
    public var envKey: String?
    public var secret: String?
    public var domain: String?
    public var username: String?
    public var tags: String
    public var notes: String?
    public var kind: VaultItemKind?
    public var oneTime: Bool?
    public var authLevel: SecretAuthLevel?
    public var expiryMode: ExpiryEditMode

    /// A nil secret keeps the existing value during an edit.
    public init(
        title: String = "",
        envKey: String? = nil,
        secret: String? = nil,
        domain: String? = nil,
        username: String? = nil,
        tags: String = "",
        notes: String? = nil,
        kind: VaultItemKind? = nil,
        oneTime: Bool? = nil,
        authLevel: SecretAuthLevel? = nil,
        expiryMode: ExpiryEditMode = .keepExisting
    ) {
        self.title = title
        self.envKey = envKey
        self.secret = secret
        self.domain = domain
        self.username = username
        self.tags = tags
        self.notes = notes
        self.kind = kind
        self.oneTime = oneTime
        self.authLevel = authLevel
        self.expiryMode = expiryMode
    }

    public init(record: SecretRecordMetadata) {
        self.init(
            title: record.title, envKey: record.envKey, domain: record.domain, username: record.username,
            tags: record.tags.joined(separator: ", "), notes: record.notes, kind: record.kind
        )
    }

    public func normalized(existingPolicy: SecretPolicy? = nil, now: Date = Date()) throws -> NormalizedSecretDraft {
        func trimmed(_ value: String?) -> String? {
            guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else {
                return nil
            }
            return value
        }

        let envKey = trimmed(self.envKey)
        guard let title = trimmed(self.title) ?? envKey else { throw SecretDraftError.missingTitle }
        let domain = trimmed(self.domain).map {
            WebDomainPolicy.normalizeDomain($0, extractFromURL: true) ?? $0.lowercased()
        }

        let expiresAt: Date?
        switch expiryMode {
        case .keepExisting: expiresAt = existingPolicy?.expiresAt
        case .setTTLMinutes(let minutes):
            guard minutes > 0 else { throw SecretDraftError.invalidTTL }
            expiresAt = now.addingTimeInterval(TimeInterval(minutes) * 60)
        case .clear: expiresAt = nil
        }

        return NormalizedSecretDraft(
            title: title,
            envKey: envKey,
            secret: secret,
            domain: domain,
            username: trimmed(username),
            tags: tags.split(whereSeparator: { $0 == "," || $0.isNewline }).compactMap { trimmed(String($0)) },
            notes: trimmed(notes),
            kind: kind,
            policy: SecretPolicy(
                expiresAt: expiresAt,
                oneTime: oneTime ?? existingPolicy?.oneTime ?? false,
                authLevel: authLevel ?? existingPolicy?.authLevel ?? .standard
            )
        )
    }
}

public struct NormalizedSecretDraft: Equatable, Sendable {
    public let title: String
    public let envKey: String?
    public let secret: String?
    public let domain: String?
    public let username: String?
    public let tags: [String]
    public let notes: String?
    public let kind: VaultItemKind?
    public let policy: SecretPolicy
}

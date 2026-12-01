#if os(macOS)
import Foundation
import KcSecretProtocol

public enum AuditOutcome: String, Codable, Equatable, Sendable {
    case approved
    case denied
    case timedOut = "timed_out"
    case unavailable
    case missing
    case expired
    case saved
    case deleted
    case copied
}

/// Zero-secret audit log record for every secret access, entry, copy, or denial.
public struct AuditEntry: Codable, Equatable, Sendable, Identifiable {
    public let id: UUID
    public let timestamp: Date
    public let action: String
    public let keys: [String]
    public let callerProcess: String
    public let commandSummary: String?
    public let outcome: AuditOutcome
    public let authMethod: ApprovalAuthMethod?
    public let deviceName: String?
    public let detail: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        action: String,
        keys: [String],
        callerProcess: String,
        commandSummary: String? = nil,
        outcome: AuditOutcome,
        authMethod: ApprovalAuthMethod? = nil,
        deviceName: String? = nil,
        detail: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.action = action
        self.keys = keys
        self.callerProcess = callerProcess
        self.commandSummary = commandSummary
        self.outcome = outcome
        self.authMethod = authMethod
        self.deviceName = deviceName
        self.detail = detail
    }
}

/// Thread-safe, bounded, 0600-persisted audit log store (strictly metadata only; never stores secret values).
public final class AuditLogStore: @unchecked Sendable {
    public let fileURL: URL
    public let maxEntries: Int
    private let lock = NSLock()
    private var entries: [AuditEntry] = []

    public static func defaultAuditURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("audit.v2.json", isDirectory: false)
    }

    public init(
        fileURL: URL = AuditLogStore.defaultAuditURL(),
        maxEntries: Int = 500
    ) {
        self.fileURL = fileURL
        self.maxEntries = maxEntries
        self.entries = Self.load(from: fileURL)
    }

    public func record(_ entry: AuditEntry) {
        lock.lock()
        entries.insert(entry, at: 0)
        if entries.count > maxEntries {
            entries.removeLast(entries.count - maxEntries)
        }
        let snapshot = entries
        lock.unlock()
        Self.save(snapshot, to: fileURL)
    }

    public func recentEntries(limit: Int = 100) -> [AuditEntry] {
        lock.lock()
        defer { lock.unlock() }
        return Array(entries.prefix(limit))
    }

    public func clear() {
        lock.lock()
        entries.removeAll()
        lock.unlock()
        Self.save([], to: fileURL)
    }

    private static func load(from url: URL) -> [AuditEntry] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([AuditEntry].self, from: data)) ?? []
    }

    private static func save(_ entries: [AuditEntry], to url: URL) {
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(entries) else { return }
        try? data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
#endif

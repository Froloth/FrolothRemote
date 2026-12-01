import Foundation
import KcSecretCrypto

/// Persistent store for registered WebAuthn Passkey public key descriptors (0600 JSON file).
/// Contains only public COSE keys and metadata — never stores private keys or secrets.
public final class PasskeyCredentialStore: @unchecked Sendable {
    public let fileURL: URL
    private let lock = NSLock()
    private var credentials: [PasskeyCredentialDescriptor] = []

    public static func defaultURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("passkeys.v2.json", isDirectory: false)
    }

    public init(fileURL: URL = PasskeyCredentialStore.defaultURL()) {
        self.fileURL = fileURL
        self.credentials = Self.load(from: fileURL)
    }

    public func list() -> [PasskeyCredentialDescriptor] {
        lock.lock()
        defer { lock.unlock() }
        return credentials
    }

    public func credential(forID id: Data) -> PasskeyCredentialDescriptor? {
        lock.lock()
        defer { lock.unlock() }
        return credentials.first(where: { $0.credentialID == id })
    }

    public func save(_ descriptor: PasskeyCredentialDescriptor) {
        lock.lock()
        if let idx = credentials.firstIndex(where: { $0.credentialID == descriptor.credentialID }) {
            credentials[idx] = descriptor
        } else {
            credentials.append(descriptor)
        }
        let snapshot = credentials
        lock.unlock()
        Self.persist(snapshot, to: fileURL)
    }

    public func updateSignCount(forCredentialID id: Data, newCount: UInt32) {
        lock.lock()
        if let idx = credentials.firstIndex(where: { $0.credentialID == id }) {
            let old = credentials[idx]
            credentials[idx] = PasskeyCredentialDescriptor(
                credentialID: old.credentialID,
                rpID: old.rpID,
                publicKeyCOSE: old.publicKeyCOSE,
                signCount: newCount,
                label: old.label,
                createdAt: old.createdAt
            )
            let snapshot = credentials
            lock.unlock()
            Self.persist(snapshot, to: fileURL)
            return
        }
        lock.unlock()
    }

    @discardableResult
    public func delete(credentialID: Data) -> Bool {
        lock.lock()
        let before = credentials.count
        credentials.removeAll { $0.credentialID == credentialID }
        let removed = credentials.count != before
        let snapshot = credentials
        lock.unlock()
        if removed {
            Self.persist(snapshot, to: fileURL)
        }
        return removed
    }

    private static func load(from url: URL) -> [PasskeyCredentialDescriptor] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([PasskeyCredentialDescriptor].self, from: data)) ?? []
    }

    private static func persist(_ items: [PasskeyCredentialDescriptor], to url: URL) {
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(items) else { return }
        try? data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

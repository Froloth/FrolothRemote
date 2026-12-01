import Foundation
import KcSecretCrypto

/// Persistent store for paired iPhone Secure Enclave P-256 public key descriptors (0600 JSON).
public final class DeviceKeyStore: @unchecked Sendable {
    public let fileURL: URL
    private let lock = NSLock()
    private var devices: [DeviceKeyDescriptor] = []

    public static func defaultURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("paired-devices.v2.json", isDirectory: false)
    }

    public init(fileURL: URL = DeviceKeyStore.defaultURL()) {
        self.fileURL = fileURL
        self.devices = Self.load(from: fileURL)
    }

    public func list() -> [DeviceKeyDescriptor] {
        lock.lock()
        defer { lock.unlock() }
        return devices
    }

    public func save(_ descriptor: DeviceKeyDescriptor) {
        lock.lock()
        if let idx = devices.firstIndex(where: { $0.deviceID == descriptor.deviceID }) {
            devices[idx] = descriptor
        } else {
            devices.append(descriptor)
        }
        let snapshot = devices
        lock.unlock()
        Self.persist(snapshot, to: fileURL)
    }

    @discardableResult
    public func delete(deviceID: UUID) -> Bool {
        lock.lock()
        let before = devices.count
        devices.removeAll { $0.deviceID == deviceID }
        let removed = devices.count != before
        let snapshot = devices
        lock.unlock()
        if removed {
            Self.persist(snapshot, to: fileURL)
        }
        return removed
    }

    private static func load(from url: URL) -> [DeviceKeyDescriptor] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([DeviceKeyDescriptor].self, from: data)) ?? []
    }

    private static func persist(_ items: [DeviceKeyDescriptor], to url: URL) {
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

import Foundation
import Network
import Swiftail

/// Feeds macOS/iOS default network interface updates from `NWPathMonitor` into a `TailnetNode`
/// so Swiftail rebinds UDP/DERP sockets automatically across Wi-Fi, Ethernet, and Cellular transitions.
public final class SwiftailPathMonitor: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.oozoofrog.RemoteSudo.swiftail.pathmonitor")
    private let lock = NSLock()
    private var monitor: NWPathMonitor?
    private var lastInterfaceName: String?

    public init() {}

    deinit {
        stop()
    }

    public func start(forwardingTo node: TailnetNode) {
        stop()
        let pathMonitor = NWPathMonitor()
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self, path.status == .satisfied else { return }
            let preferred = path.availableInterfaces.first(where: {
                $0.type == .wifi || $0.type == .wiredEthernet || $0.type == .cellular
            }) ?? path.availableInterfaces.first
            guard let interface = preferred else { return }
            let changed: Bool = self.lock.withLock {
                if self.lastInterfaceName == interface.name { return false }
                self.lastInterfaceName = interface.name
                return true
            }
            guard changed else { return }
            Task {
                await node.setDefaultInterface(interface)
            }
        }
        lock.withLock {
            lastInterfaceName = nil
            monitor = pathMonitor
        }
        pathMonitor.start(queue: queue)
    }

    public func stop() {
        let old: NWPathMonitor? = lock.withLock {
            lastInterfaceName = nil
            let current = monitor
            monitor = nil
            return current
        }
        old?.cancel()
    }
}

/// Helper for Swiftail `stateDirectory` hygiene and registration status checks.
public enum SwiftailIdentityCheck {
    /// Creates the `0700` state directory and excludes it from iCloud/Time Machine backups so
    /// device-unique WireGuard/Machine keys are never cloned onto another device.
    public static func prepareStateDirectory(_ directory: URL) throws {
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        var mutableURL = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    /// Returns `true` only when `identity.json` exists AND holds a non-empty registered `"NodeKey"`.
    /// Before the user finishes browser login, Swiftail persists only `MachineKey` and `NLKey`.
    public static func hasRegisteredNodeKey(in directory: URL) -> Bool {
        let fileURL = directory.appendingPathComponent("identity.json")
        guard let data = try? Data(contentsOf: fileURL),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let nodeKey = json["NodeKey"] as? String
        else {
            return false
        }
        return !nodeKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

/// Formats a copy-pasteable `tailscale lock sign` command from a `NodeStatus.tailnetLock` signing request.
/// Both keys are public keys; no secrets are included.
public enum SwiftailTailnetLockFormatter {
    public static func signingCommand(for status: NodeStatus) -> String? {
        guard let request = status.tailnetLock.signingRequest else { return nil }
        return "tailscale lock sign \(request.nodeKey) \(request.lockKey)"
    }

    public static func issueDescription(for status: NodeStatus) -> String? {
        guard let issue = status.tailnetLock.issue else { return nil }
        switch issue {
        case .acquiringState:
            return "Tailnet Lock 서명 정보를 가져오는 중입니다."
        case .unreadableStoredState:
            return "저장된 Tailnet Lock 상태를 읽지 못했습니다. 초기화를 눌러 다시 동기화하세요."
        case .storedStateDiverged:
            return "저장된 Tailnet Lock 체인이 현재 Tailnet과 다릅니다. 초기화를 눌러 다시 동기화하세요."
        }
    }

    public static func addressStrings(for status: NodeStatus) -> [String] {
        status.addresses.map(\.description)
    }
}

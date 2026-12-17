import CryptoKit
import Foundation
import KcSecretCrypto

/// Duration scope for Xcode MCP folder/agent permissions (`--always` vs `--for-24-hours`).
public enum HostGateTimeframe: String, Codable, Equatable, Sendable {
    case always = "always"
    case for24Hours = "24h"

    public var xcrunFlag: String {
        switch self {
        case .always: return "--always"
        case .for24Hours: return "--for-24-hours"
        }
    }

    public var displayLabel: String {
        switch self {
        case .always: return "영구 허용(--always)"
        case .for24Hours: return "24시간 허용(--for-24-hours)"
        }
    }
}

/// Closed, typed allowlist of host permission gates that `KCSecretMac` may execute on behalf of an
/// agent after `.strict` out-of-band owner approval. Arbitrary shell strings are NEVER accepted.
public enum HostGateAction: Equatable, Sendable {
    /// Executes `/usr/bin/xcrun mcp-server enable`.
    case xcodeMcpApprove
    /// Executes `/usr/bin/xcrun mcp-server allow-folder <canonicalFolderPath> (--always|--for-24-hours)`.
    case xcodeMcpAllowFolder(canonicalFolderPath: String, timeframe: HostGateTimeframe = .always)

    public var actionIdentifier: String {
        switch self {
        case .xcodeMcpApprove:
            return "xcode-mcp-approve"
        case .xcodeMcpAllowFolder:
            return "xcode-mcp-allow-folder"
        }
    }

    public var canonicalFolderPath: String? {
        switch self {
        case .xcodeMcpApprove:
            return nil
        case let .xcodeMcpAllowFolder(path, _):
            return path
        }
    }

    public var timeframe: HostGateTimeframe? {
        switch self {
        case .xcodeMcpApprove:
            return nil
        case let .xcodeMcpAllowFolder(_, timeframe):
            return timeframe
        }
    }

    /// Fixed executable path for privileged execution (never resolved from `PATH`).
    public var targetExecutable: String {
        "/usr/bin/xcrun"
    }

    /// Fixed argv passed to `/usr/bin/xcrun`.
    public var xcrunArguments: [String] {
        switch self {
        case .xcodeMcpApprove:
            return ["mcp-server", "enable"]
        case let .xcodeMcpAllowFolder(path, timeframe):
            return ["mcp-server", "allow-folder", path, timeframe.xcrunFlag]
        }
    }

    /// Fixed argv passed to `/usr/bin/sudo` (`-S` stdin password, `-k` no timestamp cache, `-p ""` empty prompt).
    public var sudoArguments: [String] {
        ["-S", "-k", "-p", "", targetExecutable] + xcrunArguments
    }

    public var displaySummary: String {
        switch self {
        case .xcodeMcpApprove:
            return "Xcode MCP 활성화 (/usr/bin/xcrun mcp-server enable)"
        case let .xcodeMcpAllowFolder(path, timeframe):
            return "Xcode MCP 폴더 허용 (\(path), \(timeframe.displayLabel))"
        }
    }

    /// Canonical SHA-256 scope digest bound into `ApprovalRequest.leaseScopeDigest` for WYSIWYS signatures.
    public var scopeDigest: String {
        let material = "host-gate-v1|\(actionIdentifier)|\(canonicalFolderPath ?? "")|\(timeframe?.rawValue ?? "")"
        return SHA256.hash(data: Data(material.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }
}

extension HostGateAction: Codable {
    private enum CodingKeys: String, CodingKey {
        case kind
        case canonicalFolderPath
        case timeframe
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "xcode-mcp-approve", "xcode_mcp_approve":
            self = .xcodeMcpApprove
        case "xcode-mcp-allow-folder", "xcode_mcp_allow_folder":
            let path = try c.decode(String.self, forKey: .canonicalFolderPath)
            let timeframe = try c.decodeIfPresent(HostGateTimeframe.self, forKey: .timeframe) ?? .always
            self = .xcodeMcpAllowFolder(canonicalFolderPath: path, timeframe: timeframe)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind,
                in: c,
                debugDescription: "Unsupported HostGateAction kind '\(kind)'."
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(actionIdentifier, forKey: .kind)
        if let path = canonicalFolderPath {
            try c.encode(path, forKey: .canonicalFolderPath)
        }
        if let timeframe {
            try c.encode(timeframe, forKey: .timeframe)
        }
    }
}

public enum HostGateValidationError: Error, Equatable, CustomStringConvertible {
    case emptyPath
    case controlCharacterInPath
    case relativePathNotAllowed(String)
    case traversalSegmentNotAllowed(String)
    case directoryDoesNotExist(String)
    case notADirectory(String)
    case restrictedSystemPath(String)
    case outsideAllowedRoots(path: String, allowedRoots: [String])
    case missingRequiredPath(String)
    case unexpectedPathForAction(String)

    public var description: String {
        switch self {
        case .emptyPath:
            return "Host gate folder path must not be empty."
        case .controlCharacterInPath:
            return "Host gate folder path must not contain NUL, newline, or control characters."
        case let .relativePathNotAllowed(path):
            return "Host gate folder path '\(path)' must be an absolute path."
        case let .traversalSegmentNotAllowed(path):
            return "Host gate folder path '\(path)' must not contain '.' or '..' traversal segments."
        case let .directoryDoesNotExist(path):
            return "Host gate folder path '\(path)' does not exist."
        case let .notADirectory(path):
            return "Host gate folder path '\(path)' is not a directory."
        case let .restrictedSystemPath(path):
            return "Host gate folder path '\(path)' points to a protected system directory and is rejected."
        case let .outsideAllowedRoots(path, allowedRoots):
            return "Host gate folder path '\(path)' is outside allowed boundary roots: \(allowedRoots.joined(separator: ", "))."
        case let .missingRequiredPath(action):
            return "Action '\(action)' requires a target directory path."
        case let .unexpectedPathForAction(action):
            return "Action '\(action)' does not accept a folder path."
        }
    }
}

/// Strict canonicalization and boundary validation for `HostGateAction` target paths.
public enum HostGatePathValidator {
    /// Protected OS directories that must never be granted to Xcode MCP folders.
    private static let exactBlockedPaths: Set<String> = [
        "/",
        "/Applications",
        "/Library",
        "/System",
        "/Users",
        "/Volumes",
        "/bin",
        "/cores",
        "/dev",
        "/etc",
        "/private",
        "/private/etc",
        "/private/var",
        "/sbin",
        "/usr",
        "/var",
    ]

    private static let blockedPrefixRoots: [String] = [
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
        "/dev",
        "/cores",
    ]

    /// Resolves symlinks, enforces existing-directory check, rejects traversal and OS system paths,
    /// and optionally checks containment under `allowedRoots`.
    public static func canonicalizeAndValidateDirectory(
        _ rawPath: String,
        allowedRoots: [String]? = nil,
        fileManager: FileManager = .default
    ) throws -> String {
        guard !rawPath.isEmpty else {
            throw HostGateValidationError.emptyPath
        }
        guard !rawPath.unicodeScalars.contains(where: { $0.value == 0 || $0.value < 0x20 || $0.value == 0x7F }) else {
            throw HostGateValidationError.controlCharacterInPath
        }
        guard rawPath.hasPrefix("/") else {
            throw HostGateValidationError.relativePathNotAllowed(rawPath)
        }
        let rawSegments = rawPath.split(separator: "/", omittingEmptySubsequences: true)
        if rawSegments.contains(".") || rawSegments.contains("..") {
            throw HostGateValidationError.traversalSegmentNotAllowed(rawPath)
        }

        // Canonicalize symlinks and normalize trailing slashes.
        let resolvedURL = URL(fileURLWithPath: rawPath).resolvingSymlinksInPath().standardizedFileURL
        var canonical = resolvedURL.path
        while canonical.count > 1 && canonical.hasSuffix("/") {
            canonical.removeLast()
        }

        var isDir: ObjCBool = false
        guard fileManager.fileExists(atPath: canonical, isDirectory: &isDir) else {
            throw HostGateValidationError.directoryDoesNotExist(canonical)
        }
        guard isDir.boolValue else {
            throw HostGateValidationError.notADirectory(canonical)
        }

        if exactBlockedPaths.contains(canonical) {
            throw HostGateValidationError.restrictedSystemPath(canonical)
        }
        for blocked in blockedPrefixRoots {
            if canonical == blocked || canonical.hasPrefix(blocked + "/") {
                throw HostGateValidationError.restrictedSystemPath(canonical)
            }
        }

        if let allowedRoots, !allowedRoots.isEmpty {
            let canonicalRoots = allowedRoots.map { root -> String in
                var r = URL(fileURLWithPath: root).resolvingSymlinksInPath().standardizedFileURL.path
                while r.count > 1 && r.hasSuffix("/") { r.removeLast() }
                return r
            }
            let permitted = canonicalRoots.contains { root in
                canonical == root || canonical.hasPrefix(root + "/")
            }
            guard permitted else {
                throw HostGateValidationError.outsideAllowedRoots(path: canonical, allowedRoots: canonicalRoots)
            }
        }

        return canonical
    }

    /// Re-validates a `HostGateAction` on the broker side so untrusted IPC/MCP payloads are always canonicalized.
    public static func validateAction(
        _ action: HostGateAction,
        allowedRoots: [String]? = nil,
        fileManager: FileManager = .default
    ) throws -> HostGateAction {
        switch action {
        case .xcodeMcpApprove:
            return .xcodeMcpApprove
        case let .xcodeMcpAllowFolder(rawPath, timeframe):
            let canonical = try canonicalizeAndValidateDirectory(
                rawPath,
                allowedRoots: allowedRoots,
                fileManager: fileManager
            )
            return .xcodeMcpAllowFolder(canonicalFolderPath: canonical, timeframe: timeframe)
        }
    }
}

/// Typed snapshot parsed from unprivileged `/usr/bin/xcrun mcp-server status`.
public struct HostGateStatus: Codable, Equatable, Sendable {
    public let permissionState: String
    public let isEnabled: Bool
    public let serverState: String?
    public let permittedFolders: [String]
    public let permittedAgentsCount: Int
    public let capturedAt: Date

    public init(
        permissionState: String,
        isEnabled: Bool,
        serverState: String? = nil,
        permittedFolders: [String],
        permittedAgentsCount: Int = 0,
        capturedAt: Date = Date()
    ) {
        self.permissionState = permissionState
        self.isEnabled = isEnabled
        self.serverState = serverState
        self.permittedFolders = permittedFolders
        self.permittedAgentsCount = permittedAgentsCount
        self.capturedAt = capturedAt
    }

    /// Returns true if the current Xcode MCP host state already satisfies `action`.
    public func isSatisfied(for action: HostGateAction) -> Bool {
        switch action {
        case .xcodeMcpApprove:
            return isEnabled
        case let .xcodeMcpAllowFolder(canonicalPath, _):
            let target = Self.normalizePath(canonicalPath)
            return permittedFolders.contains { folder in
                let normalized = Self.normalizePath(folder)
                if normalized == target { return true }
                let resolved = Self.normalizePath(
                    URL(fileURLWithPath: folder).resolvingSymlinksInPath().standardizedFileURL.path
                )
                return resolved == target
            }
        }
    }

    private static func normalizePath(_ path: String) -> String {
        var clean = path.trimmingCharacters(in: .whitespacesAndNewlines)
        while clean.count > 1 && clean.hasSuffix("/") {
            clean.removeLast()
        }
        return clean
    }
}

/// Deterministic parser for `/usr/bin/xcrun mcp-server status` output.
public enum HostGateStatusParser {
    private enum Section {
        case root
        case permittedAgents
        case permittedFolders
        case other
    }

    public static func parse(_ output: String, capturedAt: Date = Date()) -> HostGateStatus {
        var permissionState = "unknown"
        var serverState: String?
        var permittedFolders: [String] = []
        var permittedAgentsCount = 0
        var section: Section = .root

        let lines = output.components(separatedBy: .newlines)
        for rawLine in lines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }

            let isIndented = rawLine.hasPrefix(" ") || rawLine.hasPrefix("\t")
            if !isIndented {
                if let value = suffixAfterPrefix(trimmed, prefix: "Permission:") {
                    permissionState = value.lowercased()
                    section = .root
                    continue
                }
                if trimmed.caseInsensitiveCompare("Permitted agents:") == .orderedSame {
                    section = .permittedAgents
                    continue
                }
                if trimmed.caseInsensitiveCompare("Permitted folders:") == .orderedSame {
                    section = .permittedFolders
                    continue
                }
                if let value = suffixAfterPrefix(trimmed, prefix: "mcp-server:") {
                    serverState = value.lowercased()
                    section = .root
                    continue
                }
                if trimmed.hasSuffix(":") {
                    section = .other
                    continue
                }
            }

            switch section {
            case .permittedAgents:
                if !trimmed.isEmpty {
                    permittedAgentsCount += 1
                }
            case .permittedFolders:
                if let path = extractFolderPath(from: trimmed) {
                    if !permittedFolders.contains(path) {
                        permittedFolders.append(path)
                    }
                }
            case .root, .other:
                break
            }
        }

        return HostGateStatus(
            permissionState: permissionState,
            isEnabled: permissionState == "enabled",
            serverState: serverState,
            permittedFolders: permittedFolders,
            permittedAgentsCount: permittedAgentsCount,
            capturedAt: capturedAt
        )
    }

    private static func suffixAfterPrefix(_ line: String, prefix: String) -> String? {
        guard line.lowercased().hasPrefix(prefix.lowercased()) else { return nil }
        return line.dropFirst(prefix.count).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func extractFolderPath(from trimmedLine: String) -> String? {
        // Real Xcode output format: "0D32B6E4-0EAF-4692-AAAE-84A868EE31CB: /Users/oozoofrog/develop/..."
        if let colonIndex = trimmedLine.firstIndex(of: ":") {
            let candidate = trimmedLine[trimmedLine.index(after: colonIndex)...]
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if candidate.hasPrefix("/") {
                return stripTrailingSlash(candidate)
            }
        }
        // Fallback: "- /path/to/dir"
        if trimmedLine.hasPrefix("- ") {
            let candidate = String(trimmedLine.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
            if candidate.hasPrefix("/") {
                return stripTrailingSlash(candidate)
            }
        }
        // Fallback: bare "/path/to/dir"
        if trimmedLine.hasPrefix("/") {
            return stripTrailingSlash(trimmedLine)
        }
        return nil
    }

    private static func stripTrailingSlash(_ path: String) -> String {
        var clean = path
        while clean.count > 1 && clean.hasSuffix("/") {
            clean.removeLast()
        }
        return clean
    }
}

/// Active in-flight host gate approval request metadata (never contains any secret bytes).
public struct PendingHostGateInfo: Codable, Equatable, Sendable, Identifiable {
    public let requestID: UUID
    public let action: HostGateAction
    public let scopeDigest: String
    public let callerProcess: String?
    public let reason: String?
    public let createdAt: Date
    public let expiresAt: Date
    public let beforeStatus: HostGateStatus

    public var id: UUID { requestID }

    public init(
        requestID: UUID,
        action: HostGateAction,
        scopeDigest: String,
        callerProcess: String? = nil,
        reason: String? = nil,
        createdAt: Date,
        expiresAt: Date,
        beforeStatus: HostGateStatus
    ) {
        self.requestID = requestID
        self.action = action
        self.scopeDigest = scopeDigest
        self.callerProcess = callerProcess
        self.reason = reason
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.beforeStatus = beforeStatus
    }
}

/// Shared E2EE payload codec for ephemeral remote secret submission (`.requestSecretEntry` and
/// `.hostGate` admin password handoff). Always uses `sealForPeerBound` / `openFromPeerBound` with
/// request-ID AAD and zeroizes intermediate plaintext buffers via `MemoryZeroizer.zeroize`.
public enum EphemeralSecretHandoffCodec {
    public static let contextInfo = Data("kc-secret-ios-handoff-v3".utf8)

    private struct Envelope: Codable {
        let secret: String
    }

    public static func seal(
        secret: String,
        recipientPublicKeyData: Data,
        requestID: UUID
    ) throws -> E2EESealedBox {
        var payload = try JSONEncoder().encode(Envelope(secret: secret))
        defer { MemoryZeroizer.zeroize(&payload) }
        return try E2EEChannelCrypto.sealForPeerBound(
            plaintext: payload,
            recipientPublicKeyData: recipientPublicKeyData,
            contextInfo: contextInfo,
            aad: Data(requestID.uuidString.utf8)
        )
    }

    /// Decrypts `box` into raw UTF-8 secret bytes. The caller MUST zeroize the returned `Data`.
    public static func openBytes(
        _ box: E2EESealedBox,
        recipientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        requestID: UUID,
        allowLegacyRawUTF8: Bool = false
    ) throws -> Data {
        var plaintext = try E2EEChannelCrypto.openFromPeerBound(
            box,
            recipientPrivateKey: recipientPrivateKey,
            contextInfo: contextInfo,
            aad: Data(requestID.uuidString.utf8)
        )
        defer { MemoryZeroizer.zeroize(&plaintext) }

        if let envelope = try? JSONDecoder().decode(Envelope.self, from: plaintext) {
            return Data(envelope.secret.utf8)
        }
        if allowLegacyRawUTF8 {
            return Data(plaintext)
        }
        throw EnvelopeCryptoError.decryptionFailed
    }
}

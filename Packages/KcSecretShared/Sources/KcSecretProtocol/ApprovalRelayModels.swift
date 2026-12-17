import CryptoKit
import Foundation
import KcSecretCrypto

/// Shared name for device signing ports. Existing providers conform without an adapter.
public typealias DeviceKeyProvider = DeviceSigningKeyProvider

public enum ApprovalActionKind: String, Codable, Sendable, CaseIterable {
    case proxyAuth = "proxy_auth"
    case unlockMacVault = "unlock_mac_vault"
    case clipboardCopy = "clipboard_copy"
    case revealSecret = "reveal_secret"
    case createSealedDrop = "create_sealed_drop"
    case sealedDrop = "sealed_drop"
    case run
    case runWithBroker = "run_with_broker"
    case webLogin = "web-login"
    case webLoginUnderscore = "web_login"
    case webRequest = "web-request"
    case webRequestUnderscore = "web_request"
    case requestSecretEntry = "request_secret_entry"
    case issueLease = "issue_lease"
    case macUIApp = "mac_ui_app"
    case agentTool = "agent_tool"
    case hostGate = "host_gate"

    public var displayTitle: String {
        switch self {
        case .proxyAuth: "대리 인증"
        case .unlockMacVault: "Mac 보관함 잠금 해제"
        case .clipboardCopy: "클립보드 복사"
        case .revealSecret: "비밀 값 보기"
        case .createSealedDrop: "1회 공유 봉투 생성"
        case .sealedDrop: "1회 공유 봉투"
        case .run: "명령 실행"
        case .runWithBroker: "브로커로 명령 실행"
        case .webLogin, .webLoginUnderscore: "웹 로그인"
        case .webRequest, .webRequestUnderscore: "웹 요청"
        case .requestSecretEntry: "비밀 값 입력"
        case .issueLease: "접근 권한 발급"
        case .macUIApp: "Mac 앱 승인"
        case .agentTool: "에이전트 도구 승인"
        case .hostGate: "호스트 권한 승인"
        }
    }

    public var systemImage: String {
        switch self {
        case .proxyAuth: "person.badge.key"
        case .unlockMacVault: "lock.open"
        case .clipboardCopy: "doc.on.clipboard"
        case .revealSecret: "eye"
        case .createSealedDrop, .sealedDrop: "envelope.badge.shield.half.filled"
        case .run, .runWithBroker: "terminal"
        case .webLogin, .webLoginUnderscore, .webRequest, .webRequestUnderscore: "globe"
        case .requestSecretEntry: "square.and.pencil"
        case .issueLease: "clock.badge.checkmark"
        case .macUIApp: "macwindow"
        case .agentTool: "wrench.and.screwdriver"
        case .hostGate: "lock.shield.fill"
        }
    }
}

public extension ApprovalRequest {
    var actionKind: ApprovalActionKind? {
        action.flatMap(ApprovalActionKind.init(rawValue:))
    }

    static func proxyAuthScopeDigest(domain: String, reason: String) -> String {
        SHA256.hash(data: Data("proxy_auth|\(domain)|\(reason)".utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    static func proxyAuth(
        domain: String,
        reason: String,
        requesterDeviceID: UUID,
        callerProcess: String,
        timeoutSeconds: TimeInterval = 120,
        now: Date = Date()
    ) -> Self {
        Self(
            keys: [],
            action: ApprovalActionKind.proxyAuth.rawValue,
            domain: domain,
            reason: reason,
            commandSummary: reason,
            callerProcess: callerProcess,
            preferRemoteUnlock: true,
            requesterDeviceID: requesterDeviceID,
            leaseScopeDigest: proxyAuthScopeDigest(domain: domain, reason: reason),
            createdAt: now,
            timeoutSeconds: timeoutSeconds
        )
    }

    var hasValidProxyAuthScope: Bool {
        guard actionKind == .proxyAuth else { return true }
        guard keys.isEmpty, wrappedDEKs.isEmpty, macEphemeralPublicKey == nil,
              let domain, let reason, commandSummary == reason else { return false }
        return leaseScopeDigest == Self.proxyAuthScopeDigest(domain: domain, reason: reason)
    }
}

public struct ApprovalRelayEnvelope: Codable, Equatable, Sendable {
    public let request: ApprovalRequest
    public let challengeNonce: Data
    public let dispatchedAt: Date?

    public init(request: ApprovalRequest, challengeNonce: Data, dispatchedAt: Date? = nil) {
        self.request = request
        self.challengeNonce = challengeNonce
        self.dispatchedAt = dispatchedAt
    }
}

public struct RelayInboxPolicy: Sendable {
    public let localDeviceID: UUID?

    public init(localDeviceID: UUID? = nil) {
        self.localDeviceID = localDeviceID
    }

    public func admits(_ envelope: ApprovalRelayEnvelope, now: Date = Date()) -> Bool {
        let request = envelope.request
        if let localDeviceID, request.requesterDeviceID == localDeviceID { return false }
        if request.domain == RemoteInvitation.subject {
            guard request.actionKind == .agentTool, request.keys.isEmpty,
                  request.requiredAuthLevel == .strict, let summary = request.reason,
                  let invite = RemoteInvitation(summary: summary, now: now),
                  // The signed request covers the lease scope, not the reason string.
                  // Recompute the scope from the exact URL, service and expiration.
                  request.leaseScopeDigest == invite.authorization.leaseScopeDigest else { return false }
            if let recipient = request.recipientID {
                guard let localDeviceID, UUID(uuidString: recipient) == localDeviceID else { return false }
            } else if invite.isStudioPairing {
                return false
            }
        }
        return request.expiresAt > now && request.hasValidProxyAuthScope
    }
}

public enum ApprovalRelayCodec {
    public static func decodeAdmitted(
        _ raws: [Data],
        policy: RelayInboxPolicy,
        now: Date = Date()
    ) -> [ApprovalRelayEnvelope] {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return raws.compactMap { raw in
            guard let envelope = try? decoder.decode(ApprovalRelayEnvelope.self, from: raw),
                  policy.admits(envelope, now: now) else { return nil }
            return envelope
        }
    }

    public static func encode(_ envelope: ApprovalRelayEnvelope) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(envelope)
    }
}

public enum CompanionMessage: Codable, Equatable, Sendable {
    case syncState(pendingEnvelopes: [Data]?, cloudKitEnabled: Bool?, vaultSyncTimestamp: TimeInterval?)
    case registerDevice(DeviceKeyDescriptor)
    case approvalResponse(requestID: UUID, responseData: Data, needsRelay: Bool)
    case requestSync

    private static let wireVersion = 1

    /// Carries the versioned payload and legacy keys so a peer can upgrade independently.
    public func toDictionary() -> [String: Any] {
        var dictionary: [String: Any] = [:]
        switch self {
        case let .syncState(pendingEnvelopes, cloudKitEnabled, vaultSyncTimestamp):
            dictionary["type"] = "ios_sync_state"
            dictionary["pending_envelopes"] = pendingEnvelopes
            dictionary["cloudkit_enabled"] = cloudKitEnabled
            dictionary["vaultSyncTimestamp"] = vaultSyncTimestamp
        case .registerDevice(let descriptor):
            dictionary["type"] = "watch_register_device"
            dictionary["deviceID"] = descriptor.deviceID.uuidString
            dictionary["deviceName"] = descriptor.deviceName
            dictionary["publicKeyB64"] = descriptor.publicKeyX963.base64EncodedString()
            dictionary["watch_device_id"] = dictionary["deviceID"]
            dictionary["watch_device_name"] = dictionary["deviceName"]
            dictionary["watch_public_key_b64"] = dictionary["publicKeyB64"]
        case let .approvalResponse(requestID, responseData, needsRelay):
            dictionary["type"] = "watch_approval_response"
            dictionary["requestID"] = requestID.uuidString
            dictionary["responseData"] = responseData
            dictionary["needsRelay"] = needsRelay
            dictionary["request_id"] = requestID.uuidString
            dictionary["response_b64"] = responseData.base64EncodedString()
            dictionary["needs_relay"] = needsRelay
        case .requestSync:
            dictionary["type"] = "watch_request_sync"
        }
        if let payload = try? JSONEncoder().encode(self) {
            dictionary["version"] = Self.wireVersion
            dictionary["payload"] = payload
        }
        return dictionary
    }

    public static func fromDictionary(_ dictionary: [String: Any]) -> Self? {
        if dictionary["version"] != nil || dictionary["payload"] != nil {
            guard dictionary["version"] as? Int == wireVersion,
                  let payload = dictionary["payload"] as? Data else { return nil }
            return try? JSONDecoder().decode(Self.self, from: payload)
        }

        let type = dictionary["type"] as? String
        if type == "ios_sync_state" || (type == nil && (
            dictionary["pending_envelopes"] != nil || dictionary["cloudkit_enabled"] != nil
                || dictionary["vaultSyncTimestamp"] != nil
        )) {
            return .syncState(
                pendingEnvelopes: dictionary["pending_envelopes"] as? [Data],
                cloudKitEnabled: dictionary["cloudkit_enabled"] as? Bool,
                vaultSyncTimestamp: dictionary["vaultSyncTimestamp"] as? TimeInterval
            )
        }
        if type == "watch_register_device" || (type == nil && dictionary["watch_device_id"] != nil) {
            guard let id = (dictionary["deviceID"] ?? dictionary["watch_device_id"]) as? String,
                  let deviceID = UUID(uuidString: id),
                  let key = (dictionary["publicKeyB64"] ?? dictionary["watch_public_key_b64"]) as? String,
                  let publicKey = Data(base64Encoded: key), !publicKey.isEmpty else { return nil }
            let name = (dictionary["deviceName"] ?? dictionary["watch_device_name"]) as? String
            return .registerDevice(DeviceKeyDescriptor(
                deviceID: deviceID, deviceName: name ?? "Apple Watch", publicKeyX963: publicKey
            ))
        }
        if type == "watch_approval_response" || (type == nil && dictionary["request_id"] != nil) {
            guard let id = (dictionary["requestID"] ?? dictionary["request_id"]) as? String,
                  let requestID = UUID(uuidString: id) else { return nil }
            let base64 = dictionary["response_b64"] as? String
            guard let data = dictionary["responseData"] as? Data ?? base64.flatMap({ Data(base64Encoded: $0) }),
                  !data.isEmpty else { return nil }
            let needsRelay = (dictionary["needsRelay"] ?? dictionary["needs_relay"]) as? Bool ?? false
            return .approvalResponse(requestID: requestID, responseData: data, needsRelay: needsRelay)
        }
        return type == "watch_request_sync" ? .requestSync : nil
    }
}

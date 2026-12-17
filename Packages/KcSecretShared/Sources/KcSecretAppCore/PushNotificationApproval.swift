import Foundation
import KcSecretCrypto
import KcSecretProtocol

/// Shared push notification category and action identifiers used across `KCSecretIOS`,
/// `KCSecretNSE`, and `KCSecretNCE` (long-press push approval sheet).
public enum PushApprovalNotification {
    public static let categoryID = "KC_SECRET_APPROVAL"
}

/// Registered FIDO2 / WebAuthn Passkey identity persisted in the shared Keychain Access Group
/// so both `RemoteSudoIOS` and `RemoteSudoNCE` know whether FIDO approval is ready.
public struct StoredFIDOPasskeyProfile: Codable, Equatable, Sendable {
    public let passkeyDeviceID: UUID
    public let rpID: String
    public var credential: PasskeyCredentialDescriptor

    public init(passkeyDeviceID: UUID, rpID: String, credential: PasskeyCredentialDescriptor) {
        self.passkeyDeviceID = passkeyDeviceID
        self.rpID = rpID
        self.credential = credential
    }
}

public enum PushApprovalActionID: String, CaseIterable, Equatable, Codable, Sendable {
    case approve = "KC_SECRET_APPROVE"
    case approveFIDO = "KC_SECRET_APPROVE_FIDO"
    case approveSession = "KC_SECRET_APPROVE_SESSION"
    case deny = "KC_SECRET_DENY"
    case openApp = "KC_SECRET_OPEN_APP"

    public var title: String {
        switch self {
        case .approve: "Face ID로 승인"
        case .approveFIDO: "패스키(FIDO)로 승인"
        case .approveSession: "5분간 허용"
        case .deny: "거절"
        case .openApp: "앱에서 열기"
        }
    }

    public var systemImage: String {
        switch self {
        case .approve: "faceid"
        case .approveFIDO: "person.badge.key.fill"
        case .approveSession: "clock.badge.checkmark"
        case .deny: "hand.raised"
        case .openApp: "arrow.up.forward.app"
        }
    }

    public var isDestructive: Bool { self == .deny }
    public var requiresForeground: Bool { self == .openApp }
    public var requiresAuthentication: Bool { self == .approve || self == .approveFIDO || self == .approveSession }

    public var remoteAction: RemoteApprovalAction? {
        switch self {
        case .approve, .approveFIDO: .approve
        case .approveSession: .approveForSession
        case .deny: .deny
        case .openApp: nil
        }
    }

    /// Computes the exact notification actions permitted for `presentation` under `settings`.
    /// Strict / unlock / proxy-auth requests never expose session approval; secret-entry or
    /// policy-blocked requests route to the main app while still allowing direct denial.
    public static func availableActions(
        for presentation: ApprovalPresentation,
        deviceClass: AppleDeviceClass,
        settings: DeviceSettings,
        fidoPasskeyAvailable: Bool = false
    ) -> [Self] {
        if presentation.request.requiresEphemeralSecretInput {
            return [.openApp, .deny]
        }
        if presentation.blockReason(deviceClass: deviceClass, settings: settings) != nil {
            return [.openApp, .deny]
        }
        var actions: [Self] = [.approve]
        // Invitation delivery is bound to the paired phone's key. A passkey
        // assertion is a distinct identity and cannot acknowledge it.
        if fidoPasskeyAvailable && presentation.request.domain != RemoteInvitation.subject {
            actions.append(.approveFIDO)
        }
        if presentation.allowsSessionApproval {
            actions.append(.approveSession)
        }
        actions.append(.deny)
        return actions
    }
}

/// Short-lived handoff payload passed from `RemoteSudoNCE` to `RemoteSudoIOS` so interactive
/// Face ID + Secure Enclave signing runs in the active foreground app (iOS forbids biometric
/// prompts from inside `UNNotificationContentExtension`).
public struct PushApprovalHandoff: Codable, Equatable, Sendable {
    public static let urlHost = "approve"
    public static let maxAgeSeconds: TimeInterval = 45

    public let requestID: UUID
    public let action: PushApprovalActionID
    public let createdAt: Date
    // Only the notification extension persists this binding in the shared keychain.
    // A URL can navigate to the inbox but cannot recreate the user's selection.
    private let requestDigest: Data?

    public init(requestID: UUID, action: PushApprovalActionID, createdAt: Date = Date()) {
        self.requestID = requestID
        self.action = action
        self.createdAt = createdAt
        self.requestDigest = nil
    }

    public init(envelope: ApprovalRelayEnvelope, action: PushApprovalActionID, createdAt: Date = Date()) {
        self.requestID = envelope.request.id
        self.action = action
        self.createdAt = createdAt
        self.requestDigest = CanonicalRequestDigest.compute(for: envelope.request, challengeNonce: envelope.challengeNonce)
    }

    public func matches(_ envelope: ApprovalRelayEnvelope, now: Date = Date()) -> Bool {
        guard let requestDigest, requestID == envelope.request.id, isFresh(now: now),
              envelope.request.expiresAt > now else { return false }
        return requestDigest == CanonicalRequestDigest.compute(for: envelope.request, challengeNonce: envelope.challengeNonce)
    }

    public func isFresh(now: Date = Date(), maxAge: TimeInterval = PushApprovalHandoff.maxAgeSeconds) -> Bool {
        createdAt <= now.addingTimeInterval(5) && now.timeIntervalSince(createdAt) <= maxAge
    }

    public func url(scheme: String = "remote-sudo") -> URL? {
        var components = URLComponents()
        components.scheme = scheme
        components.host = Self.urlHost
        components.queryItems = [
            URLQueryItem(name: "id", value: requestID.uuidString),
            URLQueryItem(name: "action", value: action.rawValue),
        ]
        return components.url
    }

    public init?(url: URL, now: Date = Date()) {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(),
              PairingInviteCodec.supportedSchemes.contains(scheme),
              components.host?.lowercased() == Self.urlHost,
              let items = components.queryItems,
              let rawID = items.first(where: { $0.name == "id" })?.value,
              let requestID = UUID(uuidString: rawID),
              let rawAction = items.first(where: { $0.name == "action" })?.value,
              let action = PushApprovalActionID(rawValue: rawAction) else {
            return nil
        }
        self.init(requestID: requestID, action: action, createdAt: now)
    }
}

/// Prevents iOS/iPadOS biometric auto-unlock loops when Face ID, Touch ID, passcode, or
/// system permission prompts momentarily transition `scenePhase` from `.active` to `.inactive`
/// and back to `.active`.
public struct ForegroundAutoUnlockGate: Equatable, Sendable {
    public private(set) var hasAttemptedThisForeground: Bool = false

    public init() {}

    /// Returns true at most once per foreground session when all preconditions hold.
    public mutating func consumeAutoUnlockAttempt(
        isSceneActive: Bool,
        isLocked: Bool,
        isUnlockInFlight: Bool,
        hasPendingPushWork: Bool,
        hasBlockingErrorOrBanner: Bool
    ) -> Bool {
        guard isSceneActive,
              isLocked,
              !hasAttemptedThisForeground,
              !isUnlockInFlight,
              !hasPendingPushWork,
              !hasBlockingErrorOrBanner else {
            return false
        }
        hasAttemptedThisForeground = true
        return true
    }

    public mutating func markManualAttemptOrLock() {
        hasAttemptedThisForeground = true
    }

    /// Re-arms auto-unlock only on a true background transition (never on `.inactive`).
    public mutating func didEnterBackground() {
        hasAttemptedThisForeground = false
    }
}

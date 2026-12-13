import Foundation
import KcSecretProtocol

/// Shared push notification category and action identifiers used across `KCSecretIOS`,
/// `KCSecretNSE`, and `KCSecretNCE` (long-press push approval sheet).
public enum PushApprovalNotification {
    public static let categoryID = "KC_SECRET_APPROVAL"
}

public enum PushApprovalActionID: String, CaseIterable, Equatable, Codable, Sendable {
    case approve = "KC_SECRET_APPROVE"
    case approveSession = "KC_SECRET_APPROVE_SESSION"
    case deny = "KC_SECRET_DENY"
    case openApp = "KC_SECRET_OPEN_APP"

    public var title: String {
        switch self {
        case .approve: "Face ID로 승인"
        case .approveSession: "5분간 허용"
        case .deny: "거절"
        case .openApp: "앱에서 열기"
        }
    }

    public var systemImage: String {
        switch self {
        case .approve: "faceid"
        case .approveSession: "clock.badge.checkmark"
        case .deny: "hand.raised"
        case .openApp: "arrow.up.forward.app"
        }
    }

    public var isDestructive: Bool { self == .deny }
    public var requiresForeground: Bool { self == .openApp }
    public var requiresAuthentication: Bool { self == .approve || self == .approveSession }

    public var remoteAction: RemoteApprovalAction? {
        switch self {
        case .approve: .approve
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
        settings: DeviceSettings
    ) -> [Self] {
        if presentation.request.requiresEphemeralSecretInput {
            return [.openApp, .deny]
        }
        if presentation.blockReason(deviceClass: deviceClass, settings: settings) != nil {
            return [.openApp, .deny]
        }
        if presentation.allowsSessionApproval {
            return [.approve, .approveSession, .deny]
        }
        return [.approve, .deny]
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

    public init(requestID: UUID, action: PushApprovalActionID, createdAt: Date = Date()) {
        self.requestID = requestID
        self.action = action
        self.createdAt = createdAt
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

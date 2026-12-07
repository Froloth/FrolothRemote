import Foundation
import KcSecretProtocol

/// Shared push notification category and action identifiers used across `KCSecretIOS`,
/// `KCSecretNSE`, and `KCSecretNCE` (long-press push approval sheet).
public enum PushApprovalNotification {
    public static let categoryID = "KC_SECRET_APPROVAL"
}

public enum PushApprovalActionID: String, CaseIterable, Equatable, Sendable {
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

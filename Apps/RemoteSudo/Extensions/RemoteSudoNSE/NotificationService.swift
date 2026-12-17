import Foundation
import KcSecretDomain
import KcSecretStorage
import LocalAuthentication
import Security
import UserNotifications

/// Notification Service Extension running under the strict 24 MB iOS extension memory budget.
/// Gracefully handles locked-device Keychain unavailability (`errSecInteractionNotAllowed` / `-25308`)
/// by falling back to a safe non-secret approval prompt.
final class NotificationService: UNNotificationServiceExtension {
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var bestAttemptContent: UNMutableNotificationContent?

    override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        self.contentHandler = contentHandler
        let mutable = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        self.bestAttemptContent = mutable

        let metadata = CloudKitNotificationRouter.parse(userInfo: request.content.userInfo)
        let summary = metadata.summary
            ?? ApprovalPushSummaryBuilder.sanitize(request.content.userInfo["keyNames"] as? String)
            ?? ApprovalPushSummaryBuilder.defaultSummary

        if let requestID = metadata.requestID {
            mutable.threadIdentifier = CloudKitPushMetadata.threadIdentifier(for: requestID)
            var updatedUserInfo = mutable.userInfo
            updatedUserInfo[CloudKitPushMetadata.userInfoRequestIDKey] = requestID.uuidString
            mutable.userInfo = updatedUserInfo
        }

        // Probe synced keyring non-interactively; expect errSecInteractionNotAllowed (-25308) when iPhone is locked.
        let status = Self.probeSyncedKeyringLockState()
        switch status {
        case errSecSuccess:
            mutable.title = "RemoteSudo 승인 요청"
            mutable.body = "\(summary) 요청이 도착했습니다. 눌러서 Face ID로 확인하세요."
        case errSecInteractionNotAllowed, errSecItemNotFound:
            mutable.title = "RemoteSudo 승인 대기"
            mutable.body = "\(summary) · 잠금을 해제하고 Face ID로 확인하세요."
        default:
            mutable.title = "RemoteSudo 보안 알림"
            mutable.body = "새 승인 요청을 확인하려면 앱을 여세요."
        }
        mutable.sound = .default
        mutable.interruptionLevel = .timeSensitive
        mutable.relevanceScore = 1.0
        if mutable.categoryIdentifier.isEmpty {
            mutable.categoryIdentifier = "KC_SECRET_APPROVAL"
        }

        contentHandler(mutable)
    }

    override func serviceExtensionTimeWillExpire() {
        if let contentHandler, let bestAttemptContent {
            contentHandler(bestAttemptContent)
        }
    }

    private static func probeSyncedKeyringLockState() -> OSStatus {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "\(KcSecretServiceDefaults.resolvedService()).vault-keyring",
            kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
            kSecUseAuthenticationContext as String: context,
            kSecReturnAttributes as String: kCFBooleanFalse as Any,
            kSecReturnData as String: kCFBooleanFalse as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let group = KeychainMasterKeyringStore.resolveAccessGroup() {
            query[kSecAttrAccessGroup as String] = group
        }
        var result: CFTypeRef?
        return SecItemCopyMatching(query as CFDictionary, &result)
    }
}

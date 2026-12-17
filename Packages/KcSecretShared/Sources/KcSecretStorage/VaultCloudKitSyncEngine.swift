import Foundation
import KcSecretCrypto
import KcSecretProtocol
#if canImport(CloudKit)
import CloudKit
#endif

public struct VaultSyncSummary: Sendable, Equatable {
    public let uploadedCount: Int
    public let receivedCount: Int
    public let localCount: Int

    public init(uploadedCount: Int, receivedCount: Int, localCount: Int) {
        self.uploadedCount = uploadedCount
        self.receivedCount = receivedCount
        self.localCount = localCount
    }
}

public enum CloudKitRemoteNotificationKind: Sendable, Equatable {
    case vaultChanged
    case approvalRelayChanged
    case unknown
}

public enum CloudKitApprovalSubscriptionIDs {
    public static let legacyV3 = "kc-secret-approval-relay-zone-v3"
    public static let legacyV4Alert = "kc-secret-approval-request-alert-v4"
    public static let legacyV4Dismiss = "kc-secret-approval-dismiss-silent-v4"
    public static let alertQueryV5 = "kc-secret-approval-request-query-v5"
    public static let dismissQueryV5 = "kc-secret-approval-dismiss-query-v5"
    public static let vaultSilent = "kc-secret-vault-zone-silent-sub"

    public static func isDismissalSubscriptionID(_ subscriptionID: String?) -> Bool {
        guard let subscriptionID else { return false }
        return subscriptionID == legacyV4Dismiss || subscriptionID == dismissQueryV5
    }
}

/// Builds a strictly non-secret coarse action label safe to place in CloudKit `desiredKeys`
/// and APNs alert payloads. Never includes key names, domains, commands, paths, or secret values.
public enum ApprovalPushSummaryBuilder {
    public static let defaultSummary = "보안 승인 요청"
    public static let maxLength = 80

    public static func nonSecretSummary(from payloadData: Data) -> String {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        if let envelope = try? decoder.decode(ApprovalRelayEnvelope.self, from: payloadData) {
            return nonSecretSummary(for: envelope.request)
        }
        if let request = try? decoder.decode(ApprovalRequest.self, from: payloadData) {
            return nonSecretSummary(for: request)
        }
        return defaultSummary
    }

    public static func nonSecretSummary(for request: ApprovalRequest) -> String {
        let raw: String
        if request.isDesignStudioPairingConsent {
            raw = "기기 페어링 승인"
        } else if request.isPermanentLease {
            raw = "영구 접근 권한 발급"
        } else if let kind = request.actionKind {
            raw = kind.displayTitle
        } else {
            raw = defaultSummary
        }
        return sanitize(raw) ?? defaultSummary
    }

    public static func sanitize(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let singleLine = raw
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !singleLine.isEmpty else { return nil }
        if singleLine.count <= maxLength { return singleLine }
        return String(singleLine.prefix(maxLength))
    }
}

public struct CloudKitPushMetadata: Sendable, Equatable {
    public static let userInfoRequestIDKey = "remoteSudoRequestID"
    public static let threadPrefix = "approval-"

    public let kind: CloudKitRemoteNotificationKind
    public let subscriptionID: String?
    public let isDismissal: Bool
    public let requestID: UUID?
    public let summary: String?

    public init(
        kind: CloudKitRemoteNotificationKind,
        subscriptionID: String? = nil,
        isDismissal: Bool = false,
        requestID: UUID? = nil,
        summary: String? = nil
    ) {
        self.kind = kind
        self.subscriptionID = subscriptionID
        self.isDismissal = isDismissal
        self.requestID = requestID
        self.summary = summary
    }

    public static func threadIdentifier(for requestID: UUID) -> String {
        "\(threadPrefix)\(requestID.uuidString)"
    }

    public static func parseRequestID(fromThreadIdentifier threadID: String) -> UUID? {
        if threadID.hasPrefix(threadPrefix) {
            return UUID(uuidString: String(threadID.dropFirst(threadPrefix.count)))
        }
        return UUID(uuidString: threadID)
    }

    public static func parseRequestID(fromRecordName recordName: String) -> UUID? {
        for prefix in ["req-", "dismiss-", "resp-"] where recordName.hasPrefix(prefix) {
            if let uuid = UUID(uuidString: String(recordName.dropFirst(prefix.count))) {
                return uuid
            }
        }
        return UUID(uuidString: recordName)
    }

    public static func matchesDeliveredNotification(
        requestIdentifier: String,
        threadIdentifier: String,
        userInfo: [AnyHashable: Any],
        targetRequestID: UUID
    ) -> Bool {
        let expectedThread = Self.threadIdentifier(for: targetRequestID)
        if requestIdentifier == expectedThread || threadIdentifier == expectedThread {
            return true
        }
        return CloudKitNotificationRouter.parse(userInfo: userInfo).requestID == targetRequestID
    }
}

public enum CloudKitNotificationRouter {
    public static func classify(userInfo: [AnyHashable: Any]) -> CloudKitRemoteNotificationKind {
        parse(userInfo: userInfo).kind
    }

    public static func parse(userInfo: [AnyHashable: Any]) -> CloudKitPushMetadata {
        var zoneName = userInfo["zoneName"] as? String
        var subscriptionID = userInfo["subscriptionID"] as? String
        var recordName: String?
        var recordFields: [String: Any]?

        #if canImport(CloudKit)
        if let notification = CKNotification(fromRemoteNotificationDictionary: userInfo) {
            if let subID = notification.subscriptionID {
                subscriptionID = subID
            }
            if let zoneNotification = notification as? CKRecordZoneNotification,
               let ckZoneName = zoneNotification.recordZoneID?.zoneName {
                zoneName = ckZoneName
            }
            if let queryNotification = notification as? CKQueryNotification {
                if let ckZoneName = queryNotification.recordID?.zoneID.zoneName {
                    zoneName = ckZoneName
                }
                recordName = queryNotification.recordID?.recordName
                recordFields = queryNotification.recordFields
            }
        }
        #endif

        return parse(
            zoneName: zoneName,
            subscriptionID: subscriptionID,
            recordName: recordName,
            recordFields: recordFields,
            userInfo: userInfo
        )
    }

    public static func parse(
        zoneName: String?,
        subscriptionID: String?,
        recordName: String?,
        recordFields: [String: Any]?,
        userInfo: [AnyHashable: Any] = [:]
    ) -> CloudKitPushMetadata {
        let kind = classify(zoneName: zoneName, subscriptionID: subscriptionID)
        let isDismissal = kind == .approvalRelayChanged
            && CloudKitApprovalSubscriptionIDs.isDismissalSubscriptionID(subscriptionID)

        let rawRequestID = (recordFields?["requestID"] as? String)
            ?? (userInfo[CloudKitPushMetadata.userInfoRequestIDKey] as? String)
            ?? (userInfo["requestID"] as? String)
        let threadID = (userInfo["aps"] as? [AnyHashable: Any])?["thread-id"] as? String
        let requestID = rawRequestID.flatMap(UUID.init(uuidString:))
            ?? recordName.flatMap(CloudKitPushMetadata.parseRequestID(fromRecordName:))
            ?? threadID.flatMap(CloudKitPushMetadata.parseRequestID(fromThreadIdentifier:))

        let rawSummary = (recordFields?["summary"] as? String)
            ?? (userInfo["summary"] as? String)
        let summary = ApprovalPushSummaryBuilder.sanitize(rawSummary)

        return CloudKitPushMetadata(
            kind: kind,
            subscriptionID: subscriptionID,
            isDismissal: isDismissal,
            requestID: requestID,
            summary: summary
        )
    }

    private static func classify(zoneName: String?, subscriptionID: String?) -> CloudKitRemoteNotificationKind {
        let subscriptionID = subscriptionID?.lowercased() ?? ""
        if zoneName == "VaultZone" || subscriptionID.contains("vault") {
            return .vaultChanged
        }
        if zoneName == "ApprovalRelayZone" || subscriptionID.contains("approval") || subscriptionID.contains("relay") {
            return .approvalRelayChanged
        }
        return .unknown
    }
}

public enum VaultCloudKitSyncEngine {
    private typealias RecordState = (
        version: Int,
        lamportClock: UInt64,
        isDeleted: Bool,
        encryptedPayload: EncryptedEnvelope?
    )

    /// Pulls and applies remote records before uploading local changes.
    /// If remote metadata cannot be decrypted, the vault rejects the batch and no upload is attempted.
    public static func synchronize(
        vault: EncryptedVaultStore,
        transport: any CloudKitApprovalRelayTransport,
        forceUploadAll: Bool = false
    ) throws -> VaultSyncSummary {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let remotes = try transport.fetchEncryptedBlobs(since: nil).map {
            try decoder.decode(SyncRecordEnvelope.self, from: $0)
        }

        var remoteStates: [UUID: RecordState] = [:]
        for remote in remotes {
            remoteStates[remote.recordID] = state(of: remote)
        }

        try vault.applyRemoteEnvelopes(remotes)
        let locals = try vault.exportSyncEnvelopes()

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]

        var uploadMap: [UUID: Data] = [:]
        for local in locals {
            if !forceUploadAll, let remoteState = remoteStates[local.recordID], remoteState == state(of: local) {
                continue
            }
            uploadMap[local.recordID] = try encoder.encode(local)
        }

        if !uploadMap.isEmpty {
            try transport.uploadEncryptedBlobs(uploadMap)
        }
        return VaultSyncSummary(
            uploadedCount: uploadMap.count,
            receivedCount: remotes.count,
            localCount: locals.count
        )
    }

    private static func state(of envelope: SyncRecordEnvelope) -> RecordState {
        (envelope.version, envelope.lamportClock, envelope.isDeleted, envelope.encryptedPayload)
    }
}

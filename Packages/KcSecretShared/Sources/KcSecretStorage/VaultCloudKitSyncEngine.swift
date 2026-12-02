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

public enum CloudKitNotificationRouter {
    public static func classify(userInfo: [AnyHashable: Any]) -> CloudKitRemoteNotificationKind {
        #if canImport(CloudKit)
        if let notification = CKNotification(fromRemoteNotificationDictionary: userInfo) {
            let zoneNotification = notification as? CKRecordZoneNotification
            let kind = classify(
                zoneName: zoneNotification?.recordZoneID?.zoneName,
                subscriptionID: notification.subscriptionID
            )
            if kind != .unknown { return kind }
        }
        #endif

        return classify(
            zoneName: userInfo["zoneName"] as? String,
            subscriptionID: userInfo["subscriptionID"] as? String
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

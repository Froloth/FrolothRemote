import Foundation
import KcSecretCrypto
import KcSecretProtocol
#if canImport(CloudKit)
import CloudKit
#endif

public enum CloudKitTransportError: Error, LocalizedError, Equatable, CustomStringConvertible {
    case serverRecordChanged
    case notAuthenticated
    case unavailable(String)
    case invalidRecord(String)

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .serverRecordChanged:
            return "CloudKit CAS conflict: another device already modified or claimed this record."
        case .notAuthenticated:
            return "iCloud account is not signed in or CloudKit container is unavailable."
        case let .unavailable(reason):
            return "CloudKit transport unavailable: \(reason)"
        case let .invalidRecord(reason):
            return "Invalid CloudKit record payload: \(reason)"
        }
    }
}

/// Relay transport extension over CloudKit `ApprovalRelayZone` implementing CAS `.ifServerRecordUnchanged`
/// so Any-One-Device-Wins race conditions resolve atomically across iPhone, iPad, Mac, and Apple Watch.
public protocol CloudKitApprovalRelayTransport: CloudKitEnvelopeTransport, Sendable {
    func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws
    func fetchPendingApprovalRequests(since: Date?) throws -> [Data]
    func commitApprovalResponseCAS(
        requestID: UUID,
        responseData: Data,
        expectedChangeTag: String?
    ) throws -> String
    func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)?
    func dismissApprovalRequest(requestID: UUID) throws
    func registerSilentSubscriptions() throws
    func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws
    func fetchTrustedDevices() throws -> [DeviceKeyDescriptor]
    /// Removes the `TrustedDeviceKey` record so the device stops reappearing on every sync.
    /// Deleting a record that does not exist succeeds.
    func deleteTrustedDevice(deviceID: UUID) throws
}

/// Deterministic offline/OSS CloudKit Private DB test double enforcing exact `ifServerRecordUnchanged` CAS.
public final class InMemoryCloudKitTransport: CloudKitApprovalRelayTransport, @unchecked Sendable {
    private struct StoredBlob {
        var data: Data
        var updatedAt: Date
        var changeTag: String
    }

    private struct StoredApprovalRequest {
        var data: Data
        var createdAt: Date
        var dismissed: Bool
    }

    private struct StoredDecision {
        var data: Data
        var changeTag: String
    }

    private let lock = NSLock()
    private let now: @Sendable () -> Date
    private var vaultBlobs: [UUID: StoredBlob] = [:]
    private var approvalRequests: [UUID: StoredApprovalRequest] = [:]
    private var approvalDecisions: [UUID: StoredDecision] = [:]
    private var trustedDevices: [UUID: DeviceKeyDescriptor] = [:]
    private var tagCounter: Int = 0
    public private(set) var registeredSubscriptions: Int = 0
    public private(set) var dismissedRequestIDs: [UUID] = []

    public init(now: @escaping @Sendable () -> Date = { Date() }) {
        self.now = now
    }

    public func uploadEncryptedBlobs(_ blobs: [UUID: Data]) throws {
        guard !blobs.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        let timestamp = now()
        for (id, data) in blobs {
            tagCounter += 1
            vaultBlobs[id] = StoredBlob(data: data, updatedAt: timestamp, changeTag: "v-\(tagCounter)")
        }
    }

    public func fetchEncryptedBlobs(since: Date?) throws -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        return vaultBlobs.values.compactMap { entry in
            if let since, entry.updatedAt <= since { return nil }
            return entry.data
        }
    }

    public func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        approvalRequests[requestID] = StoredApprovalRequest(data: payloadData, createdAt: now(), dismissed: false)
    }

    public func fetchPendingApprovalRequests(since: Date?) throws -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        return approvalRequests.compactMap { id, req in
            if req.dismissed || approvalDecisions[id] != nil { return nil }
            if let since, req.createdAt <= since { return nil }
            return req.data
        }
    }

    public func commitApprovalResponseCAS(
        requestID: UUID,
        responseData: Data,
        expectedChangeTag: String?
    ) throws -> String {
        lock.lock()
        defer { lock.unlock() }
        if let existing = approvalDecisions[requestID] {
            guard expectedChangeTag == existing.changeTag else {
                throw CloudKitTransportError.serverRecordChanged
            }
            tagCounter += 1
            let nextTag = "d-\(tagCounter)"
            approvalDecisions[requestID] = StoredDecision(data: responseData, changeTag: nextTag)
            return nextTag
        }
        guard expectedChangeTag == nil else {
            throw CloudKitTransportError.serverRecordChanged
        }
        tagCounter += 1
        let nextTag = "d-\(tagCounter)"
        approvalDecisions[requestID] = StoredDecision(data: responseData, changeTag: nextTag)
        return nextTag
    }

    public func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)? {
        lock.lock()
        defer { lock.unlock() }
        guard let dec = approvalDecisions[requestID] else { return nil }
        return (dec.data, dec.changeTag)
    }

    public func dismissApprovalRequest(requestID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        if var req = approvalRequests[requestID] {
            req.dismissed = true
            approvalRequests[requestID] = req
        }
        dismissedRequestIDs.append(requestID)
    }

    public func registerSilentSubscriptions() throws {
        lock.lock()
        defer { lock.unlock() }
        registeredSubscriptions += 3
    }

    public func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws {
        lock.lock()
        defer { lock.unlock() }
        trustedDevices[descriptor.deviceID] = descriptor
    }

    public func fetchTrustedDevices() throws -> [DeviceKeyDescriptor] {
        lock.lock()
        defer { lock.unlock() }
        return Array(trustedDevices.values)
    }

    public func deleteTrustedDevice(deviceID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        trustedDevices[deviceID] = nil
    }
}

public enum RelayZoneRetentionPolicy {
    public static let relayRecordTypes: Set<String> = [
        "ApprovalRelayRequest",
        "ApprovalRelayResponse",
        "ApprovalRelayDismissal",
    ]
    public static let defaultTTL: TimeInterval = 24 * 60 * 60
    public static let pruneThrottleInterval: TimeInterval = 60 * 60

    public static func isExpired(
        recordType: String,
        timestamp: Date?,
        now: Date = Date(),
        ttl: TimeInterval = defaultTTL
    ) -> Bool {
        guard relayRecordTypes.contains(recordType), let timestamp else { return false }
        return now.timeIntervalSince(timestamp) > ttl
    }

    public static func shouldPrune(
        lastPrunedAt: Date?,
        now: Date = Date(),
        minInterval: TimeInterval = pruneThrottleInterval
    ) -> Bool {
        guard let lastPrunedAt else { return true }
        return now.timeIntervalSince(lastPrunedAt) >= minInterval
    }
}

public struct RelayZoneDeltaState<Key: Hashable & Sendable, Value: Sendable>: Sendable {
    public private(set) var records: [Key: Value] = [:]
    public private(set) var hasChangeToken: Bool = false

    public init() {}

    public mutating func apply(changed: [Key: Value], deleted: Set<Key>, hasChangeToken: Bool) {
        for key in deleted {
            records.removeValue(forKey: key)
        }
        for (key, value) in changed {
            records[key] = value
        }
        self.hasChangeToken = hasChangeToken
    }

    public mutating func reset() {
        records.removeAll()
        hasChangeToken = false
    }
}

#if canImport(CloudKit)
/// Production CloudKit Private Database transport using atomic custom zones (`VaultZone`, `ApprovalRelayZone`)
/// and `.ifServerRecordUnchanged` CAS saves for multi-device sync & Any-One-Device-Wins relay.
public final class CloudKitPrivateDatabaseTransport: CloudKitApprovalRelayTransport, @unchecked Sendable {
    public static let vaultZoneID = CKRecordZone.ID(zoneName: "VaultZone", ownerName: CKCurrentUserDefaultName)
    public static let relayZoneID = CKRecordZone.ID(zoneName: "ApprovalRelayZone", ownerName: CKCurrentUserDefaultName)

    public static func resolveContainerIdentifier(
        bundle: Bundle = .main,
        fallback: String = "iCloud.io.kc-secret.vault"
    ) -> String {
        if let raw = bundle.object(forInfoDictionaryKey: "KCSecretCloudKitContainerIdentifier") as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !trimmed.contains("$(") {
                return trimmed
            }
        }
        return fallback
    }

    public let containerIdentifier: String
    private let lock = NSLock()
    private let zoneSetupLock = NSLock()
    private let relayCacheLock = NSLock()
    private let pruneQueue = DispatchQueue(label: "io.kc-secret.cloudkit.relay-prune", qos: .utility)
    private var _database: CKDatabase?
    private var ensuredZones = false
    private var relayZoneChangeToken: CKServerChangeToken?
    private var relayRecordsByID: [CKRecord.ID: CKRecord] = [:]
    private var lastRelayPruneAt: Date?

    private var database: CKDatabase {
        lock.lock()
        defer { lock.unlock() }
        if let db = _database { return db }
        let db = CKContainer(identifier: containerIdentifier).privateCloudDatabase
        _database = db
        return db
    }

    public init(containerIdentifier: String = CloudKitPrivateDatabaseTransport.resolveContainerIdentifier()) {
        self.containerIdentifier = containerIdentifier
    }

    private func ensureZonesIfNeeded() throws {
        lock.lock()
        let already = ensuredZones
        lock.unlock()
        if already { return }

        zoneSetupLock.lock()
        defer { zoneSetupLock.unlock() }

        lock.lock()
        let alreadyAfterWait = ensuredZones
        lock.unlock()
        if alreadyAfterWait { return }

        let op = CKModifyRecordZonesOperation(
            recordZonesToSave: [CKRecordZone(zoneID: Self.vaultZoneID), CKRecordZone(zoneID: Self.relayZoneID)],
            recordZoneIDsToDelete: nil
        )
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var error: Error? }
        let box = Box()
        op.modifyRecordZonesResultBlock = { result in
            if case let .failure(err) = result { box.error = err }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 15) == .success else {
            op.cancel()
            throw CloudKitTransportError.unavailable("CloudKit 영역 초기화 시간이 초과되었습니다.")
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        lock.lock()
        ensuredZones = true
        lock.unlock()
    }

    public func uploadEncryptedBlobs(_ blobs: [UUID: Data]) throws {
        guard !blobs.isEmpty else { return }
        try ensureZonesIfNeeded()

        let records: [CKRecord] = blobs.map { id, data in
            let recID = CKRecord.ID(recordName: "vault-\(id.uuidString)", zoneID: Self.vaultZoneID)
            let record = CKRecord(recordType: "VaultItemEnvelope", recordID: recID)
            record["payload"] = data as NSData
            record["updatedAt"] = Date() as NSDate
            return record
        }
        try modifyRecordsCAS(records, savePolicy: .changedKeys)
    }

    public func fetchEncryptedBlobs(since: Date?) throws -> [Data] {
        try ensureZonesIfNeeded()
        let records = try fetchZoneRecords(zoneID: Self.vaultZoneID, recordType: "VaultItemEnvelope")
        return try records.compactMap { rec in
            if let since, let updated = rec["updatedAt"] as? Date, updated <= since {
                return nil
            }
            guard let payload = rec["payload"] as? Data else {
                throw CloudKitTransportError.invalidRecord("Missing encrypted vault payload.")
            }
            return payload
        }
    }

    public func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws {
        try ensureZonesIfNeeded()
        let summary = ApprovalPushSummaryBuilder.nonSecretSummary(from: payloadData)
        let recID = CKRecord.ID(recordName: "req-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        let record = CKRecord(recordType: "ApprovalRelayRequest", recordID: recID)
        record["payload"] = payloadData as NSData
        record["requestID"] = requestID.uuidString as NSString
        record["summary"] = summary as NSString
        record["dismissed"] = 0 as NSNumber
        record["createdAt"] = Date() as NSDate
        do {
            try modifyRecordsCAS([record], savePolicy: .ifServerRecordUnchanged, rethrowSchemaError: true)
        } catch let ckErr as CKError where Self.isSchemaOrArgumentError(ckErr) {
            let fallback = CKRecord(recordType: "ApprovalRelayRequest", recordID: recID)
            fallback["payload"] = payloadData as NSData
            fallback["requestID"] = requestID.uuidString as NSString
            fallback["dismissed"] = 0 as NSNumber
            fallback["createdAt"] = Date() as NSDate
            try modifyRecordsCAS([fallback], savePolicy: .ifServerRecordUnchanged)
        }
    }

    public func fetchPendingApprovalRequests(since: Date?) throws -> [Data] {
        try ensureZonesIfNeeded()
        let records = try fetchRelayZoneRecordsDelta(
            recordTypes: RelayZoneRetentionPolicy.relayRecordTypes
        )
        scheduleRelayCleanupIfNeeded(records: records)
        var resolvedRequestIDs: Set<String> = []
        for rec in records {
            if rec.recordType == "ApprovalRelayResponse" || rec.recordType == "ApprovalRelayDismissal" {
                if let reqID = rec["requestID"] as? String {
                    resolvedRequestIDs.insert(reqID)
                }
            }
        }
        return records.compactMap { rec in
            guard rec.recordType == "ApprovalRelayRequest" else { return nil }
            let dismissed = (rec["dismissed"] as? NSNumber)?.intValue ?? 0
            guard dismissed == 0 else { return nil }
            if let reqID = rec["requestID"] as? String, resolvedRequestIDs.contains(reqID) {
                return nil
            }
            if let since, let created = rec["createdAt"] as? Date, created <= since {
                return nil
            }
            return rec["payload"] as? Data
        }
    }

    public func commitApprovalResponseCAS(
        requestID: UUID,
        responseData: Data,
        expectedChangeTag: String?
    ) throws -> String {
        try ensureZonesIfNeeded()
        let recID = CKRecord.ID(recordName: "resp-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        if expectedChangeTag != nil {
            // If updating with an explicit expectedChangeTag, fetch first & verify changeTag match
            let existing = try fetchRecord(id: recID)
            if existing?.recordChangeTag != expectedChangeTag {
                throw CloudKitTransportError.serverRecordChanged
            }
            let target = existing ?? CKRecord(recordType: "ApprovalRelayResponse", recordID: recID)
            target["payload"] = responseData as NSData
            target["requestID"] = requestID.uuidString as NSString
            let saved = try modifyRecordsCAS([target], savePolicy: .ifServerRecordUnchanged)
            return saved.first?.recordChangeTag ?? ""
        } else {
            let record = CKRecord(recordType: "ApprovalRelayResponse", recordID: recID)
            record["payload"] = responseData as NSData
            record["requestID"] = requestID.uuidString as NSString
            let saved = try modifyRecordsCAS([record], savePolicy: .ifServerRecordUnchanged)
            return saved.first?.recordChangeTag ?? ""
        }
    }

    public func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)? {
        try ensureZonesIfNeeded()
        let recID = CKRecord.ID(recordName: "resp-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        guard let record = try fetchRecord(id: recID),
              let data = record["payload"] as? Data else {
            return nil
        }
        return (data, record.recordChangeTag ?? "")
    }

    public func dismissApprovalRequest(requestID: UUID) throws {
        try ensureZonesIfNeeded()
        // Write a separate ApprovalRelayDismissal record instead of mutating ApprovalRelayRequest,
        // so the alert subscription on ApprovalRelayRequest fires exactly once (on creation) and
        // losing devices receive a silent dismissal push with zero extra alert banners.
        let recID = CKRecord.ID(recordName: "dismiss-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        let record = CKRecord(recordType: "ApprovalRelayDismissal", recordID: recID)
        record["requestID"] = requestID.uuidString as NSString
        record["dismissedAt"] = Date() as NSDate
        _ = try? modifyRecordsCAS([record], savePolicy: .changedKeys)
    }

    public func registerSilentSubscriptions() throws {
        try ensureZonesIfNeeded()

        // Best-effort cleanup of legacy v3 zone-wide subscription so TrustedDeviceKey updates don't fire duplicate pushes.
        _ = try? modifySubscriptions(
            toSave: nil,
            toDelete: [CloudKitApprovalSubscriptionIDs.legacyV3],
            timeout: 8
        )

        let vaultSub = CKRecordZoneSubscription(
            zoneID: Self.vaultZoneID,
            subscriptionID: CloudKitApprovalSubscriptionIDs.vaultSilent
        )
        let vaultInfo = CKSubscription.NotificationInfo()
        vaultInfo.shouldSendContentAvailable = true
        vaultSub.notificationInfo = vaultInfo

        let v5Subscriptions = buildV5QuerySubscriptions(vaultSub: vaultSub)
        do {
            try modifySubscriptions(toSave: v5Subscriptions, toDelete: nil, timeout: 15)
            // Remove legacy v4 zone subscriptions only after v5 query subscriptions succeed,
            // preventing both duplicate banners and an unsubscribed gap on migration.
            _ = try? modifySubscriptions(
                toSave: nil,
                toDelete: [
                    CloudKitApprovalSubscriptionIDs.legacyV4Alert,
                    CloudKitApprovalSubscriptionIDs.legacyV4Dismiss,
                ],
                timeout: 8
            )
            return
        } catch let ckErr as CKError where Self.isSchemaOrArgumentError(ckErr) {
            // Fall back to v4 zone subscriptions if the container schema has not yet indexed
            // ApprovalRelayRequest / ApprovalRelayDismissal for CKQuerySubscription.
            let v4Subscriptions = buildV4ZoneSubscriptions(vaultSub: vaultSub)
            do {
                try modifySubscriptions(toSave: v4Subscriptions, toDelete: nil, timeout: 15)
            } catch let err as CloudKitTransportError {
                throw err
            } catch {
                throw CloudKitTransportError.unavailable(error.localizedDescription)
            }
        } catch let err as CloudKitTransportError {
            throw err
        } catch {
            throw CloudKitTransportError.unavailable(error.localizedDescription)
        }
    }

    private func buildV5QuerySubscriptions(vaultSub: CKSubscription) -> [CKSubscription] {
        let dismissSub = CKQuerySubscription(
            recordType: "ApprovalRelayDismissal",
            predicate: NSPredicate(value: true),
            subscriptionID: CloudKitApprovalSubscriptionIDs.dismissQueryV5,
            options: [.firesOnRecordCreation]
        )
        dismissSub.zoneID = Self.relayZoneID
        let dismissInfo = CKSubscription.NotificationInfo()
        dismissInfo.desiredKeys = ["requestID"]
        dismissInfo.shouldSendContentAvailable = true
        dismissSub.notificationInfo = dismissInfo

        var toSave: [CKSubscription] = [dismissSub]

        let includeAlert: Bool
        #if !os(watchOS)
        includeAlert = true
        #else
        includeAlert = isSubscriptionMissing(id: CloudKitApprovalSubscriptionIDs.alertQueryV5)
        #endif

        if includeAlert {
            let alertSub = CKQuerySubscription(
                recordType: "ApprovalRelayRequest",
                predicate: NSPredicate(value: true),
                subscriptionID: CloudKitApprovalSubscriptionIDs.alertQueryV5,
                options: [.firesOnRecordCreation]
            )
            alertSub.zoneID = Self.relayZoneID
            let alertInfo = CKSubscription.NotificationInfo()
            alertInfo.title = "RemoteSudo 승인 요청"
            alertInfo.alertBody = "Mac에서 보안 승인 요청이 도착했습니다. 눌러서 확인하세요."
            alertInfo.soundName = "default"
            alertInfo.category = "KC_SECRET_APPROVAL"
            alertInfo.desiredKeys = ["requestID", "summary"]
            alertInfo.collapseIDKey = "requestID"
            alertInfo.shouldSendContentAvailable = true
            alertInfo.shouldSendMutableContent = true
            alertSub.notificationInfo = alertInfo
            toSave.append(alertSub)
        }

        toSave.append(vaultSub)
        return toSave
    }

    private func buildV4ZoneSubscriptions(vaultSub: CKSubscription) -> [CKSubscription] {
        let dismissSub = CKRecordZoneSubscription(
            zoneID: Self.relayZoneID,
            subscriptionID: CloudKitApprovalSubscriptionIDs.legacyV4Dismiss
        )
        dismissSub.recordType = "ApprovalRelayDismissal"
        let dismissInfo = CKSubscription.NotificationInfo()
        dismissInfo.shouldSendContentAvailable = true
        dismissSub.notificationInfo = dismissInfo

        var toSave: [CKSubscription] = [dismissSub]

        let includeAlert: Bool
        #if !os(watchOS)
        includeAlert = true
        #else
        includeAlert = isSubscriptionMissing(id: CloudKitApprovalSubscriptionIDs.legacyV4Alert)
        #endif

        if includeAlert {
            let alertSub = CKRecordZoneSubscription(
                zoneID: Self.relayZoneID,
                subscriptionID: CloudKitApprovalSubscriptionIDs.legacyV4Alert
            )
            alertSub.recordType = "ApprovalRelayRequest"
            let alertInfo = CKSubscription.NotificationInfo()
            alertInfo.title = "RemoteSudo 승인 요청"
            alertInfo.alertBody = "Mac에서 보안 키 접근 승인을 요청했습니다. 눌러서 확인하세요."
            alertInfo.soundName = "default"
            alertInfo.category = "KC_SECRET_APPROVAL"
            alertInfo.shouldSendContentAvailable = true
            alertInfo.shouldSendMutableContent = true
            alertSub.notificationInfo = alertInfo
            toSave.append(alertSub)
        }

        toSave.append(vaultSub)
        return toSave
    }

    #if os(watchOS)
    private func isSubscriptionMissing(id: String) -> Bool {
        final class SubscriptionCheck: @unchecked Sendable { var isMissing = false }
        let check = SubscriptionCheck()
        let checkSem = DispatchSemaphore(value: 0)
        database.fetch(withSubscriptionID: id) { _, error in
            check.isMissing = (error as? CKError)?.code == .unknownItem
            checkSem.signal()
        }
        return checkSem.wait(timeout: .now() + 8) == .success && check.isMissing
    }
    #endif

    private func modifySubscriptions(
        toSave: [CKSubscription]?,
        toDelete: [CKSubscription.ID]?,
        timeout: TimeInterval
    ) throws {
        let op = CKModifySubscriptionsOperation(
            subscriptionsToSave: toSave,
            subscriptionIDsToDelete: toDelete
        )
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var error: Error? }
        let box = Box()
        op.modifySubscriptionsResultBlock = { result in
            if case let .failure(err) = result { box.error = err }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + timeout) == .success else {
            op.cancel()
            throw CloudKitTransportError.unavailable("CloudKit 알림 구독 등록 시간이 초과되었습니다.")
        }
        if let err = box.error {
            if let ckErr = err as? CKError, Self.isSchemaOrArgumentError(ckErr) {
                throw ckErr
            }
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
    }

    private static func isSchemaOrArgumentError(_ error: CKError) -> Bool {
        switch error.code {
        case .invalidArguments, .serverRejectedRequest, .unknownItem:
            return true
        case .partialFailure:
            return error.partialErrorsByItemID?.values.contains { inner in
                guard let ckErr = inner as? CKError else { return false }
                return ckErr.code == .invalidArguments
                    || ckErr.code == .serverRejectedRequest
                    || ckErr.code == .unknownItem
            } ?? false
        default:
            return false
        }
    }

    public func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws {
        try ensureZonesIfNeeded()
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        let data = try enc.encode(descriptor)
        let recID = CKRecord.ID(recordName: "dev-\(descriptor.deviceID.uuidString)", zoneID: Self.relayZoneID)
        let record = CKRecord(recordType: "TrustedDeviceKey", recordID: recID)
        record["payload"] = data as NSData
        record["updatedAt"] = Date() as NSDate
        try modifyRecordsCAS([record], savePolicy: .changedKeys)
    }

    public func fetchTrustedDevices() throws -> [DeviceKeyDescriptor] {
        try ensureZonesIfNeeded()
        let records = try fetchZoneRecords(zoneID: Self.relayZoneID, recordType: "TrustedDeviceKey")
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return records.compactMap { rec in
            guard let data = rec["payload"] as? Data else { return nil }
            return try? dec.decode(DeviceKeyDescriptor.self, from: data)
        }
    }

    public func deleteTrustedDevice(deviceID: UUID) throws {
        try ensureZonesIfNeeded()
        let recID = CKRecord.ID(recordName: "dev-\(deviceID.uuidString)", zoneID: Self.relayZoneID)
        let op = CKModifyRecordsOperation(recordsToSave: nil, recordIDsToDelete: [recID])
        final class Box: @unchecked Sendable { var error: Error? }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        op.modifyRecordsResultBlock = { result in
            if case let .failure(err) = result { box.error = err }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 20) == .success else {
            op.cancel()
            throw CloudKitTransportError.unavailable("CloudKit did not confirm the device deletion.")
        }
        if let ckErr = box.error as? CKError {
            let missing = ckErr.code == .unknownItem
                || ckErr.partialErrorsByItemID?.values.allSatisfy { ($0 as? CKError)?.code == .unknownItem } == true
            if missing { return }
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
    }

    @discardableResult
    private func modifyRecordsCAS(
        _ records: [CKRecord],
        savePolicy: CKModifyRecordsOperation.RecordSavePolicy,
        rethrowSchemaError: Bool = false
    ) throws -> [CKRecord] {
        let op = CKModifyRecordsOperation(recordsToSave: records, recordIDsToDelete: nil)
        op.savePolicy = savePolicy
        op.isAtomic = true

        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var saved: [CKRecord] = []
            var error: Error?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        op.perRecordSaveBlock = { _, result in
            if case let .success(rec) = result {
                box.lock.lock()
                box.saved.append(rec)
                box.lock.unlock()
            }
        }
        op.modifyRecordsResultBlock = { result in
            if case let .failure(err) = result {
                box.lock.lock()
                box.error = err
                box.lock.unlock()
            }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 20) == .success else {
            throw CloudKitTransportError.unavailable("CloudKit did not confirm the write.")
        }
        if let ckErr = box.error as? CKError,
           ckErr.code == .serverRecordChanged || ckErr.partialErrorsByItemID?.values.contains(where: {
               ($0 as? CKError)?.code == .serverRecordChanged
           }) == true {
            throw CloudKitTransportError.serverRecordChanged
        }
        if rethrowSchemaError, let ckErr = box.error as? CKError, Self.isSchemaOrArgumentError(ckErr) {
            throw ckErr
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        guard box.saved.count == records.count else {
            throw CloudKitTransportError.unavailable("CloudKit did not confirm every record write.")
        }
        return box.saved
    }

    private func fetchRecord(id: CKRecord.ID) throws -> CKRecord? {
        final class Box: @unchecked Sendable {
            var record: CKRecord?
            var error: Error?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        database.fetch(withRecordID: id) { record, error in
            box.record = record
            box.error = error
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 15) == .success else {
            throw CloudKitTransportError.unavailable("Timed out fetching CloudKit record.")
        }
        if let ckErr = box.error as? CKError, ckErr.code == .unknownItem {
            return nil
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        return box.record
    }

    private func fetchRelayZoneRecordsDelta(recordTypes: Set<String>) throws -> [CKRecord] {
        for attempt in 0..<2 {
            let previousToken: CKServerChangeToken? = relayCacheLock.withLock {
                attempt == 0 ? relayZoneChangeToken : nil
            }
            let config = CKFetchRecordZoneChangesOperation.ZoneConfiguration(
                previousServerChangeToken: previousToken
            )
            let op = CKFetchRecordZoneChangesOperation(
                recordZoneIDs: [Self.relayZoneID],
                configurationsByRecordZoneID: [Self.relayZoneID: config]
            )

            final class Box: @unchecked Sendable {
                let lock = NSLock()
                var changed: [CKRecord.ID: CKRecord] = [:]
                var deleted: Set<CKRecord.ID> = []
                var latestToken: CKServerChangeToken?
                var zoneError: Error?
                var opError: Error?
            }
            let box = Box()
            let sem = DispatchSemaphore(value: 0)

            op.recordWasChangedBlock = { _, result in
                guard case let .success(rec) = result,
                      RelayZoneRetentionPolicy.relayRecordTypes.contains(rec.recordType) else { return }
                box.lock.lock()
                box.deleted.remove(rec.recordID)
                box.changed[rec.recordID] = rec
                box.lock.unlock()
            }
            op.recordWithIDWasDeletedBlock = { recID, _ in
                box.lock.lock()
                box.changed.removeValue(forKey: recID)
                box.deleted.insert(recID)
                box.lock.unlock()
            }
            op.recordZoneChangeTokensUpdatedBlock = { _, token, _ in
                guard let token else { return }
                box.lock.lock()
                box.latestToken = token
                box.lock.unlock()
            }
            op.recordZoneFetchResultBlock = { _, result in
                box.lock.lock()
                defer { box.lock.unlock() }
                switch result {
                case let .success((token, _, _)):
                    box.latestToken = token
                case let .failure(err):
                    box.zoneError = err
                }
            }
            op.fetchRecordZoneChangesResultBlock = { result in
                if case let .failure(err) = result {
                    box.lock.lock()
                    box.opError = err
                    box.lock.unlock()
                }
                sem.signal()
            }
            database.add(op)
            guard sem.wait(timeout: .now() + 20) == .success else {
                op.cancel()
                throw CloudKitTransportError.unavailable("Timed out fetching CloudKit relay zone changes.")
            }

            if let ckErr = (box.zoneError ?? box.opError) as? CKError {
                if ckErr.code == .zoneNotFound {
                    relayCacheLock.withLock {
                        relayZoneChangeToken = nil
                        relayRecordsByID.removeAll()
                    }
                    return []
                }
                if ckErr.code == .changeTokenExpired, previousToken != nil, attempt == 0 {
                    relayCacheLock.withLock {
                        relayZoneChangeToken = nil
                        relayRecordsByID.removeAll()
                    }
                    continue
                }
            }
            if let err = box.opError ?? box.zoneError {
                throw CloudKitTransportError.unavailable(err.localizedDescription)
            }

            return relayCacheLock.withLock {
                if previousToken == nil {
                    relayRecordsByID.removeAll()
                }
                for recID in box.deleted {
                    relayRecordsByID.removeValue(forKey: recID)
                }
                for (recID, rec) in box.changed {
                    relayRecordsByID[recID] = rec
                }
                if let token = box.latestToken {
                    relayZoneChangeToken = token
                }
                return relayRecordsByID.values.filter { recordTypes.contains($0.recordType) }
            }
        }
        return []
    }

    private func scheduleRelayCleanupIfNeeded(records: [CKRecord], now: Date = Date()) {
        let shouldRun = relayCacheLock.withLock { () -> Bool in
            guard RelayZoneRetentionPolicy.shouldPrune(lastPrunedAt: lastRelayPruneAt, now: now) else {
                return false
            }
            lastRelayPruneAt = now
            return true
        }
        guard shouldRun else { return }

        let expiredIDs: [CKRecord.ID] = records.compactMap { rec in
            let timestamp = (rec["createdAt"] as? Date)
                ?? (rec["dismissedAt"] as? Date)
                ?? rec.creationDate
            guard RelayZoneRetentionPolicy.isExpired(
                recordType: rec.recordType,
                timestamp: timestamp,
                now: now
            ) else { return nil }
            return rec.recordID
        }
        guard !expiredIDs.isEmpty else { return }

        pruneQueue.async { [weak self] in
            guard let self else { return }
            let batchSize = 100
            var index = 0
            while index < expiredIDs.count {
                let end = min(index + batchSize, expiredIDs.count)
                let batch = Array(expiredIDs[index..<end])
                index = end

                let op = CKModifyRecordsOperation(recordsToSave: nil, recordIDsToDelete: batch)
                op.isAtomic = false
                let sem = DispatchSemaphore(value: 0)
                final class Box: @unchecked Sendable { var succeeded = false }
                let box = Box()
                op.modifyRecordsResultBlock = { result in
                    if case .success = result { box.succeeded = true }
                    sem.signal()
                }
                self.database.add(op)
                guard sem.wait(timeout: .now() + 20) == .success else {
                    op.cancel()
                    return
                }
                if box.succeeded {
                    self.relayCacheLock.withLock {
                        for recID in batch {
                            self.relayRecordsByID.removeValue(forKey: recID)
                        }
                    }
                }
            }
        }
    }

    private func fetchZoneRecords(zoneID: CKRecordZone.ID, recordType: String) throws -> [CKRecord] {
        try fetchZoneRecords(zoneID: zoneID, recordTypes: [recordType])
    }

    private func fetchZoneRecords(zoneID: CKRecordZone.ID, recordTypes: Set<String>) throws -> [CKRecord] {
        // The vault diff treats absent records as pending uploads and requires a complete snapshot.
        let requiresCompleteResults = zoneID == Self.vaultZoneID
        let config = CKFetchRecordZoneChangesOperation.ZoneConfiguration(previousServerChangeToken: nil)
        let op = CKFetchRecordZoneChangesOperation(
            recordZoneIDs: [zoneID],
            configurationsByRecordZoneID: [zoneID: config]
        )

        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var recordsByID: [CKRecord.ID: CKRecord] = [:]
            var deletedIDs: Set<CKRecord.ID> = []
            var recordError: Error?
            var zoneError: Error?
            var opError: Error?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)

        op.recordWasChangedBlock = { _, result in
            box.lock.lock()
            defer { box.lock.unlock() }
            switch result {
            case let .success(rec) where recordTypes.contains(rec.recordType):
                box.deletedIDs.remove(rec.recordID)
                box.recordsByID[rec.recordID] = rec
            case let .failure(err) where requiresCompleteResults:
                box.recordError = err
            default:
                break
            }
        }
        op.recordWithIDWasDeletedBlock = { recID, _ in
            box.lock.lock()
            box.recordsByID.removeValue(forKey: recID)
            box.deletedIDs.insert(recID)
            box.lock.unlock()
        }
        op.recordZoneFetchResultBlock = { _, result in
            if case let .failure(err) = result {
                if !requiresCompleteResults, let ckErr = err as? CKError, ckErr.code == .zoneNotFound {
                    return
                }
                box.lock.lock()
                box.zoneError = err
                box.lock.unlock()
            }
        }
        op.fetchRecordZoneChangesResultBlock = { result in
            if case let .failure(err) = result {
                box.lock.lock()
                box.opError = err
                box.lock.unlock()
            }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 20) == .success else {
            op.cancel()
            throw CloudKitTransportError.unavailable("Timed out fetching CloudKit zone records.")
        }
        if let err = box.opError ?? box.zoneError ?? box.recordError {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        return Array(box.recordsByID.values)
    }
}
#endif

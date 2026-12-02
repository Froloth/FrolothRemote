import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import Security
import Testing
@testable import KcSecretStorage

@Suite("Vault CloudKit Auto-Sync")
struct VaultAutoSyncTests {
    @Test("Reading a CLI-migrated record imports its legacy key without making it active")
    func legacyFallbackImportsKey() throws {
        let devices = Devices()
        defer { devices.cleanUp() }
        let legacyStore = InMemoryMasterKeyStore()
        let legacyVault = EncryptedVaultStore(vaultURL: devices.a.vaultURL, masterKeyStore: legacyStore)
        try legacyVault.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "legacy-test-value")

        let service = "kc-secret-test-\(UUID().uuidString).vault-keyring"
        defer {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
            ]
            var dataProtectionQuery = query
            dataProtectionQuery[kSecUseDataProtectionKeychain as String] = true
            _ = SecItemDelete(dataProtectionQuery as CFDictionary)
            _ = SecItemDelete(query as CFDictionary)
        }
        let keyring = KeychainMasterKeyringStore(
            service: service, synchronizable: false, legacyFallbackStore: legacyStore
        )
        let macVault = EncryptedVaultStore(vaultURL: legacyVault.vaultURL, keyringStore: keyring)
        let legacyID = LegacyMasterKeyStoreAdapter.legacyNamespaceID
        #expect(try keyring.allKeyIDs().isEmpty)
        #expect(try macVault.get(name: "TEST_TOKEN") == "legacy-test-value")

        let reopenedKeyring = KeychainMasterKeyringStore(
            service: service, synchronizable: false, legacyFallbackStore: nil
        )
        let reopenedVault = EncryptedVaultStore(vaultURL: legacyVault.vaultURL, keyringStore: reopenedKeyring)
        #expect(try reopenedKeyring.allKeyIDs() == [legacyID])
        #expect(try reopenedVault.get(name: "TEST_TOKEN") == "legacy-test-value")
        let active = try reopenedKeyring.activeMasterKey()
        #expect(active.id != legacyID)
        reopenedKeyring.evictCachedKeys()
        #expect(try reopenedKeyring.activeMasterKey().id == active.id)
    }

    @Test("Rewrapping preserves record metadata and skips tombstones and unchanged vaults")
    func rewrapLegacyRecordsIsIdempotent() throws {
        let devices = Devices()
        defer { devices.cleanUp() }
        let vault = devices.a
        let legacyKey = EnvelopeCrypto.generateMasterKey()
        let legacyID = LegacyMasterKeyStoreAdapter.legacyNamespaceID
        let (activeID, _) = try vault.keyringStore.activeMasterKey()
        try vault.keyringStore.importMasterKey(id: legacyID, key: legacyKey)

        let existing = try vault.putRecord(title: "Existing Token", secret: "current-test-value")
        let secret = "legacy-test-value"
        let createdAt = Date(timeIntervalSince1970: 1_700_000_000)
        let policy = SecretPolicy(expiresAt: Date(timeIntervalSince1970: 1_900_000_000), oneTime: true, authLevel: .strict)
        let original = SecretRecordMetadata(
            title: "Test Token", envKey: "TEST_TOKEN", domain: "example.com", username: "test-user",
            tags: ["test"], notes: "Original note", policy: policy, byteCount: secret.utf8.count,
            maskedPreview: "••••", version: 4, createdAt: createdAt, updatedAt: createdAt,
            origin: .autoFillImport, lamportClock: 7, recordChangeTag: "test-change-tag"
        )
        let oldAAD = Data("\(original.id.uuidString)|\(original.version)|\(original.primaryLookupName)".utf8)
        let oldPayload = try EnvelopeCrypto.seal(plaintext: Data(secret.utf8), masterKey: legacyKey, aad: oldAAD)
        let tombstone = SecretRecordMetadata(
            title: "Deleted Token", byteCount: 0, maskedPreview: "", createdAt: createdAt, updatedAt: createdAt,
            isDeleted: true
        )
        let deletedPayload = try EnvelopeCrypto.sealV2(
            plaintext: Data(), masterKey: legacyKey, masterKeyID: legacyID, aadHeader: ImmutableAADHeader(from: tombstone)
        )
        let deletedRecord = EncryptedVaultRecord(metadata: tombstone, encryptedPayload: deletedPayload)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var doc = try decoder.decode(EncryptedVaultDocument.self, from: Data(contentsOf: vault.vaultURL))
        let existingRecord = try #require(doc.records.first)
        doc.records += [EncryptedVaultRecord(metadata: original, encryptedPayload: oldPayload), deletedRecord]
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(doc).write(to: vault.vaultURL, options: .atomic)

        #expect(try vault.rewrapLegacyMasterKeyRecordsIfNeeded() == 1)
        #expect(try vault.get(name: "TEST_TOKEN") == secret)
        let expected = SecretRecordMetadata(
            id: original.id, title: original.title, envKey: original.envKey, domain: original.domain,
            username: original.username, tags: original.tags, notes: original.notes, policy: original.policy,
            byteCount: original.byteCount, maskedPreview: original.maskedPreview, version: original.version + 1,
            createdAt: original.createdAt, updatedAt: existing.updatedAt, origin: original.origin,
            lamportClock: original.lamportClock + 1, recordChangeTag: original.recordChangeTag
        )
        let bytesBefore = try Data(contentsOf: vault.vaultURL)
        let rewritten = try decoder.decode(EncryptedVaultDocument.self, from: bytesBefore)
        let wrapped = try #require(rewritten.records.first { $0.metadata.id == original.id })
        #expect(wrapped.metadata == expected)
        #expect(wrapped.encryptedPayload.version == EncryptedEnvelope.v2Version)
        #expect(wrapped.encryptedPayload.masterKeyID == activeID)
        #expect(wrapped.encryptedPayload.aadHeader == ImmutableAADHeader(from: expected))
        #expect(rewritten.records.first { $0.metadata.id == existing.id } == existingRecord)
        #expect(rewritten.records.first { $0.metadata.id == tombstone.id } == deletedRecord)

        let path = vault.vaultURL.path
        let fileManager = FileManager.default
        try fileManager.setAttributes([.modificationDate: createdAt], ofItemAtPath: path)
        let modifiedBefore = try #require(try fileManager.attributesOfItem(atPath: path)[.modificationDate] as? Date)
        #expect(try vault.rewrapLegacyMasterKeyRecordsIfNeeded() == 0)
        #expect(try Data(contentsOf: vault.vaultURL) == bytesBefore)
        let modifiedAfter = try #require(try fileManager.attributesOfItem(atPath: path)[.modificationDate] as? Date)
        #expect(modifiedAfter == modifiedBefore)
    }

    @Test("After rewrapping and sync, a second device can decrypt with only the new key")
    func rewrappedRecordConvergesWithoutLegacyKey() throws {
        let devices = Devices()
        defer { devices.cleanUp() }
        let legacyKey = EnvelopeCrypto.generateMasterKey()
        let legacyID = LegacyMasterKeyStoreAdapter.legacyNamespaceID
        let legacyVault = EncryptedVaultStore(
            vaultURL: devices.a.vaultURL, masterKeyStore: InMemoryMasterKeyStore(initialKey: legacyKey)
        )
        let original = try legacyVault.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "legacy-test-value")
        _ = try VaultCloudKitSyncEngine.synchronize(vault: legacyVault, transport: devices.transport)

        try devices.a.keyringStore.importMasterKey(id: legacyID, key: legacyKey)
        let (activeID, _) = try devices.a.keyringStore.activeMasterKey()
        #expect(activeID != legacyID)
        #expect(try devices.a.rewrapLegacyMasterKeyRecordsIfNeeded() == 1)
        let sent = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        #expect(sent == VaultSyncSummary(uploadedCount: 1, receivedCount: 1, localCount: 1))

        #expect(try devices.b.keyringStore.allKeyIDs() == [activeID])
        let received = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)
        #expect(received == VaultSyncSummary(uploadedCount: 0, receivedCount: 1, localCount: 1))
        #expect(try devices.b.get(name: "TEST_TOKEN") == "legacy-test-value")
        let remote = try #require(try devices.b.recordMetadata(forLookupName: "TEST_TOKEN"))
        #expect(remote.id == original.id)
        #expect(remote.version == original.version + 1)
        #expect(remote.lamportClock == original.lamportClock + 1)
    }

    @Test("An added record reaches the second device without another upload")
    func newRecordConverges() throws {
        let devices = Devices()
        defer { devices.cleanUp() }

        try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "test-value")

        let initial = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        #expect(initial == VaultSyncSummary(uploadedCount: 1, receivedCount: 0, localCount: 1))
        let originalBlobs = try devices.transport.fetchEncryptedBlobs(since: nil)

        let received = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)
        #expect(received == VaultSyncSummary(uploadedCount: 0, receivedCount: 1, localCount: 1))
        #expect(try devices.b.get(name: "TEST_TOKEN") == "test-value")

        let rechecked = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        #expect(rechecked == VaultSyncSummary(uploadedCount: 0, receivedCount: 1, localCount: 1))
        #expect(try devices.transport.fetchEncryptedBlobs(since: nil) == originalBlobs)
    }

    @Test("An edit on the second device reaches the first device without another upload")
    func editConverges() throws {
        let devices = Devices()
        defer { devices.cleanUp() }

        let original = try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "test-value")
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)

        let edited = try devices.b.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "updated-test-value")
        #expect(edited.id == original.id)
        #expect(edited.version == original.version + 1)

        let sent = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)
        #expect(sent == VaultSyncSummary(uploadedCount: 1, receivedCount: 1, localCount: 1))

        let received = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        #expect(received == VaultSyncSummary(uploadedCount: 0, receivedCount: 1, localCount: 1))
        #expect(try devices.a.get(name: "TEST_TOKEN") == "updated-test-value")
    }

    @Test("A deletion reaches the first device as a tombstone without another upload")
    func deletionConverges() throws {
        let devices = Devices()
        defer { devices.cleanUp() }

        let original = try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "test-value")
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)
        #expect(try devices.b.get(name: "TEST_TOKEN") == "test-value")

        let deleted = try devices.b.delete(name: "TEST_TOKEN")
        try #require(deleted)
        #expect(try devices.b.delete(name: "TEST_TOKEN") == false)

        let sent = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)
        #expect(sent == VaultSyncSummary(uploadedCount: 1, receivedCount: 1, localCount: 1))

        let received = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        #expect(received == VaultSyncSummary(uploadedCount: 0, receivedCount: 1, localCount: 1))
        #expect(try devices.a.listRecords().isEmpty)
        #expect(try devices.a.get(name: "TEST_TOKEN") == nil)
        #expect(try devices.a.metadata(name: "TEST_TOKEN") == nil)
        #expect(try devices.a.recordMetadata(forLookupName: "Test Token") == nil)

        let envelopes = try devices.a.exportSyncEnvelopes()
        let tombstone = try #require(envelopes.first)
        #expect(tombstone.recordID == original.id)
        #expect(tombstone.version == original.version + 1)
        #expect(tombstone.lamportClock == original.lamportClock + 1)
        #expect(tombstone.isDeleted)
        #expect(try devices.a.openSyncEnvelope(tombstone) == "")
    }

    @Test("A recreated secret has a fresh ID and keeps the tombstone")
    func recreatingKeepsTombstone() throws {
        let devices = Devices()
        defer { devices.cleanUp() }

        let original = try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "test-value")
        let deleted = try devices.a.delete(name: "Test Token")
        try #require(deleted)

        let recreated = try devices.a.putRecord(
            title: "Test Token",
            envKey: "TEST_TOKEN",
            secret: "replacement-test-value",
            preservingID: original.id
        )
        #expect(recreated.id != original.id)
        #expect(try devices.a.listRecords().map(\.id) == [recreated.id])
        #expect(try devices.a.get(name: "TEST_TOKEN") == "replacement-test-value")

        let envelopes = try devices.a.exportSyncEnvelopes()
        #expect(envelopes.count == 2)
        #expect(envelopes.first { $0.recordID == original.id }?.isDeleted == true)
    }

    @Test("Same-version offline edits converge to one winner and one conflict copy")
    func offlineEditsConverge() throws {
        let devices = Devices()
        defer { devices.cleanUp() }
        let record = try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "initial")
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)

        try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "offline-a")
        try devices.b.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "offline-b")
        let aEdits = try devices.a.exportSyncEnvelopes()
        let bEdits = try devices.b.exportSyncEnvelopes()
        let aEdit = try #require(aEdits.first)
        let bEdit = try #require(bEdits.first)
        #expect(aEdit.version == bEdit.version)
        #expect(aEdit.updatedAt == bEdit.updatedAt)
        let resolution = VaultSyncConflictResolver.resolve(local: aEdit, remote: bEdit)
        #expect(resolution == VaultSyncConflictResolver.resolve(local: bEdit, remote: aEdit))
        guard case let .keepWinnerWithConflictCopy(winner, copy) = resolution else {
            Issue.record("Same-version edits should produce a winner and a conflict copy.")
            return
        }

        // Sync the losing edit first to exercise replacement of an identical-version remote payload.
        let a = winner == aEdit ? devices.b : devices.a
        let b = winner == aEdit ? devices.a : devices.b
        let loser = winner == aEdit ? bEdit : aEdit
        let first = try VaultCloudKitSyncEngine.synchronize(vault: a, transport: devices.transport)
        #expect(first.uploadedCount == 1)
        let reconciled = try VaultCloudKitSyncEngine.synchronize(vault: b, transport: devices.transport)
        #expect(reconciled.uploadedCount == 2)
        _ = try VaultCloudKitSyncEngine.synchronize(vault: a, transport: devices.transport)
        try b.applyRemoteEnvelopes([loser, loser])
        let finalB = try VaultCloudKitSyncEngine.synchronize(vault: b, transport: devices.transport)
        let finalA = try VaultCloudKitSyncEngine.synchronize(vault: a, transport: devices.transport)
        #expect(finalB.uploadedCount == 0)
        #expect(finalA.uploadedCount == 0)

        let idsA = try a.exportSyncEnvelopes().map(\.recordID)
        let idsB = try b.exportSyncEnvelopes().map(\.recordID)
        #expect(idsA.count == 2)
        #expect(idsB.count == 2)
        #expect(Set(idsA) == Set(idsB))
        #expect(Set(idsA) == Set([record.id, copy.recordID]))
        let winningValue = try #require(try b.get(name: "TEST_TOKEN"))
        #expect(try a.get(name: "TEST_TOKEN") == winningValue)
        let records = try a.listRecords()
        let conflict = try #require(records.first { $0.id == copy.recordID })
        let preservedValue = try #require(try a.get(name: conflict.primaryLookupName))
        #expect(Set([winningValue, preservedValue]) == Set(["offline-a", "offline-b"]))
    }

    @Test("A mismatched outer version is skipped while valid records in the batch still apply")
    func mismatchedOuterVersionIsSkipped() throws {
        let devices = Devices()
        defer { devices.cleanUp() }
        try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "original")
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)

        let updated = try devices.a.putRecord(title: "Test Token", envKey: "TEST_TOKEN", secret: "newer-local")
        let independent = try devices.b.putRecord(title: "Other Token", envKey: "OTHER_TOKEN", secret: "other")
        let remotes = try devices.b.exportSyncEnvelopes()
        let stale = try #require(remotes.first { $0.recordID == updated.id })
        let valid = try #require(remotes.first { $0.recordID == independent.id })
        let tampered = SyncRecordEnvelope(
            recordID: stale.recordID,
            version: updated.version + 1,
            lamportClock: stale.lamportClock,
            updatedAt: stale.updatedAt,
            isDeleted: stale.isDeleted,
            encryptedMetadata: stale.encryptedMetadata,
            encryptedPayload: stale.encryptedPayload
        )

        try devices.a.applyRemoteEnvelopes([tampered, valid])
        #expect(try devices.a.get(name: "TEST_TOKEN") == "newer-local")
        #expect(try devices.a.recordMetadata(forLookupName: "TEST_TOKEN")?.version == updated.version)
        #expect(try devices.a.get(name: "OTHER_TOKEN") == "other")
    }

    @Test("Applying an unchanged remote envelope leaves the vault modification date intact")
    func unchangedRemoteDoesNotRewriteVault() throws {
        let devices = Devices()
        defer { devices.cleanUp() }
        try devices.a.putRecord(title: "Test Token", secret: "unchanged")
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)
        let remotes = try devices.b.exportSyncEnvelopes()

        let fileManager = FileManager.default
        let path = devices.a.vaultURL.path
        try fileManager.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1_700_000_000)], ofItemAtPath: path)
        let before = try #require(try fileManager.attributesOfItem(atPath: path)[.modificationDate] as? Date)
        try devices.a.applyRemoteEnvelopes(remotes)
        let after = try #require(try fileManager.attributesOfItem(atPath: path)[.modificationDate] as? Date)
        #expect(after == before)
    }

    @Test("Force upload sends every local record even when remote state matches")
    func forceUploadAll() throws {
        let devices = Devices()
        defer { devices.cleanUp() }

        try devices.a.putRecord(title: "First Token", secret: "first-test-value")
        try devices.a.putRecord(title: "Second Token", secret: "second-test-value")
        _ = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)

        let unchanged = try VaultCloudKitSyncEngine.synchronize(vault: devices.a, transport: devices.transport)
        #expect(unchanged == VaultSyncSummary(uploadedCount: 0, receivedCount: 2, localCount: 2))

        let forced = try VaultCloudKitSyncEngine.synchronize(
            vault: devices.a,
            transport: devices.transport,
            forceUploadAll: true
        )
        #expect(forced == VaultSyncSummary(uploadedCount: 2, receivedCount: 2, localCount: 2))

        let received = try VaultCloudKitSyncEngine.synchronize(vault: devices.b, transport: devices.transport)
        #expect(received == VaultSyncSummary(uploadedCount: 0, receivedCount: 2, localCount: 2))
    }

    @Test("Routes vault, approval relay, and unrelated notifications")
    func routesNotifications() {
        #expect(CloudKitNotificationRouter.classify(userInfo: ["zoneName": "VaultZone"]) == .vaultChanged)
        #expect(CloudKitNotificationRouter.classify(userInfo: ["zoneName": "ApprovalRelayZone"]) == .approvalRelayChanged)

        let vaultPush = ["subscriptionID": "kc-secret-VAULT-zone-silent-sub"]
        let approvalPush = ["subscriptionID": "kc-secret-APPROVAL-request-alert-v4"]
        let relayPush = ["subscriptionID": "kc-secret-RELAY"]
        #expect(CloudKitNotificationRouter.classify(userInfo: vaultPush) == .vaultChanged)
        #expect(CloudKitNotificationRouter.classify(userInfo: approvalPush) == .approvalRelayChanged)
        #expect(CloudKitNotificationRouter.classify(userInfo: relayPush) == .approvalRelayChanged)
        #expect(CloudKitNotificationRouter.classify(userInfo: ["subscriptionID": "unrelated"]) == .unknown)
    }

    private struct Devices {
        let a: EncryptedVaultStore
        let b: EncryptedVaultStore
        let transport = InMemoryCloudKitTransport()
        private let directory: URL

        init() {
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("kc-secret-auto-sync-\(UUID().uuidString)", isDirectory: true)
            let keyID = UUID()
            let key = EnvelopeCrypto.generateMasterKey()
            let timestamp = Date(timeIntervalSince1970: 1_800_000_000)
            self.directory = directory
            a = EncryptedVaultStore(
                vaultURL: directory.appendingPathComponent("a.json"),
                keyringStore: InMemoryMasterKeyringStore(initialKeyID: keyID, initialKey: key),
                now: { timestamp }
            )
            b = EncryptedVaultStore(
                vaultURL: directory.appendingPathComponent("b.json"),
                keyringStore: InMemoryMasterKeyringStore(initialKeyID: keyID, initialKey: key),
                now: { timestamp }
            )
        }

        func cleanUp() {
            try? FileManager.default.removeItem(at: directory)
        }
    }
}

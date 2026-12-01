import Foundation
import KcSecretCore
import KcSecretDomain
import KcSecretStorage
import Testing

@Suite("Encrypted Vault & v0.1 Migration")
struct EncryptedVaultTests {
    private func makeTempVaultURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("kc-secret-vault-test-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("vault.v2.json", isDirectory: false)
    }

    @Test("EncryptedVaultStore encrypts payloads on disk with 0600 permissions and never decrypts on metadata/list/status")
    func vaultMetadataNeverDecrypts() throws {
        let vaultURL = makeTempVaultURL()
        defer { try? FileManager.default.removeItem(at: vaultURL.deletingLastPathComponent()) }

        let keyStore = InMemoryMasterKeyStore()
        let vault = EncryptedVaultStore(vaultURL: vaultURL, masterKeyStore: keyStore)
        let secret = "sk-ant-api03-very-sensitive-secret-token-9999"

        let meta = try vault.putRecord(
            title: "Anthropic Production",
            envKey: "ANTHROPIC_API_KEY",
            secret: secret,
            tags: ["ai", "prod"],
            notes: "Main coding agent key",
            policy: SecretPolicy(authLevel: .strict)
        )

        #expect(meta.version == 1)
        #expect(meta.maskedPreview == "sk-a...9999")
        #expect(meta.byteCount == secret.utf8.count)
        #expect(vault.decryptionCount == 0)

        // Raw vault file must exist, have 0600 permissions, and never contain plaintext secret
        let rawDiskText = try String(contentsOf: vaultURL, encoding: .utf8)
        #expect(!rawDiskText.contains(secret))
        let attrs = try FileManager.default.attributesOfItem(atPath: vaultURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        // list(), metadata(), searchRecords(), and CLI `status` must perform ZERO payload decryptions
        let listed = try vault.list()
        #expect(listed.count == 1)
        #expect(listed[0].name == "ANTHROPIC_API_KEY")

        let lookedUp = try vault.metadata(name: "ANTHROPIC_API_KEY")
        #expect(lookedUp?.maskedPreview == "sk-a...9999")
        #expect(lookedUp?.policy.authLevel == .strict)

        let searched = try vault.searchRecords(query: "anthropic", tag: "prod")
        #expect(searched.count == 1)
        #expect(vault.decryptionCount == 0)

        let output = CapturedOutput()
        let runner = AppRunner(store: vault, output: output)
        #expect(runner.run(arguments: ["status", "ANTHROPIC_API_KEY"]) == 0)
        #expect(output.stdout.contains("Value: sk-a...9999"))
        #expect(output.stdout.contains("Auth: strict"))
        #expect(output.stdout.contains("Tags: ai, prod"))
        #expect(!output.stdout.contains(secret))
        #expect(vault.decryptionCount == 0)

        // Only explicit get() decrypts the payload
        #expect(try vault.get(name: "ANTHROPIC_API_KEY") == secret)
        #expect(vault.decryptionCount == 1)

        // Updating increments version
        let updated = try vault.putRecord(
            title: "Anthropic Production",
            envKey: "ANTHROPIC_API_KEY",
            secret: "sk-ant-api03-rotated-secret-value-1111",
            tags: ["ai", "prod"]
        )
        #expect(updated.version == 2)
        #expect(updated.id == meta.id)
    }

    @Test("MigratingSecretStore falls back to v0.1 store and migrates non-expired keys cleanly")
    func legacyFallbackAndMigration() throws {
        let vaultURL = makeTempVaultURL()
        defer { try? FileManager.default.removeItem(at: vaultURL.deletingLastPathComponent()) }

        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let vault = EncryptedVaultStore(
            vaultURL: vaultURL,
            masterKeyStore: InMemoryMasterKeyStore(),
            now: { now }
        )
        let legacy = InMemorySecretStore(now: { now })
        try legacy.set(name: "LEGACY_TOKEN", secret: "legacy-secret-value-12345")
        try legacy.set(
            name: "EXPIRED_TOKEN",
            secret: "expired-secret-value-67890",
            policy: SecretPolicy(expiresAt: now.addingTimeInterval(-10))
        )

        let migrating = MigratingSecretStore(primary: vault, legacy: legacy, now: { now })

        // Transparent read fallback before migration
        #expect(try migrating.get(name: "LEGACY_TOKEN") == "legacy-secret-value-12345")
        #expect(try migrating.legacyPendingKeys().count == 2)

        // Run CLI `kc-secret migrate --delete-legacy`
        let output = CapturedOutput()
        let runner = AppRunner(store: migrating, output: output, now: { now })
        #expect(runner.run(arguments: ["migrate", "--delete-legacy"]) == 0)
        #expect(output.stdout.contains("1 migrated"))
        #expect(output.stdout.contains("1 expired purged"))
        #expect(output.stdout.contains("1 legacy deleted"))
        #expect(!output.stdout.contains("legacy-secret-value-12345"))

        #expect(try migrating.legacyPendingKeys().isEmpty)
        #expect(legacy.entries.isEmpty)
        #expect(try vault.get(name: "LEGACY_TOKEN") == "legacy-secret-value-12345")
    }
}

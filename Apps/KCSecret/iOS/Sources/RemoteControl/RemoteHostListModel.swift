import Foundation
import KcSecretAppCore
import KcSecretDomain
import KcSecretStorage
import Observation
import RFBKit

/// Live state of a credential-free `RFBServerProbe` run.
enum RemoteProbeState: Equatable {
    case running
    case succeeded(RFBProbeResult)
    case failed(String)
}

/// How the editor wants the Keychain credential of a profile to change on save.
enum RemoteCredentialChange: Equatable {
    /// Leave any stored Keychain password untouched.
    case keep
    /// Store this password in the Keychain (never in JSON or `UserDefaults`).
    case set(String)
    /// Remove any stored Keychain password (auth kind needs none, or a vault key is bound).
    case clear
}

enum RemoteCredentialError: LocalizedError, Equatable {
    case vaultLocked(String)
    case vaultKeyNotFound(String)
    case missingPassword

    var errorDescription: String? {
        switch self {
        case let .vaultLocked(name):
            return "Unlock the vault to use the bound key \"\(name)\"."
        case let .vaultKeyNotFound(name):
            return "No vault item named \"\(name)\" was found."
        case .missingPassword:
            return "No password is stored in the Keychain for this Mac. Edit the host to add one."
        }
    }
}

/// View model for the Remote Control tab.
///
/// Non-secret profiles persist through `RemoteHostRegistry` (with a read-only fallback to the
/// legacy PadVNC `hosts.json`). Passwords go only to `KeychainRemoteCredentialStore`, or are
/// resolved on demand from the unlocked `VaultSession` when `vaultKeyName` is bound.
@MainActor
@Observable
final class RemoteHostListModel {
    private(set) var profiles: [RemoteHostProfile] = []
    private(set) var storedCredentialIDs: Set<UUID> = []
    private(set) var probeStates: [UUID: RemoteProbeState] = [:]
    var lastErrorMessage: String?

    @ObservationIgnored let registry: RemoteHostRegistry
    @ObservationIgnored let vault: VaultSession?

    init(vault: VaultSession?, registry: RemoteHostRegistry? = nil) {
        self.vault = vault
        self.registry = registry ?? RemoteHostRegistry(
            storageURL: RemoteHostRegistry.defaultStorageURL,
            legacyPadVNCStorageURL: Self.legacyPadVNCStorageURL,
            credentialStore: KeychainRemoteCredentialStore()
        )
    }

    /// `Application Support/PadVNC/hosts.json`, the PadVNC MVP layout (bare profile array).
    static var legacyPadVNCStorageURL: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("PadVNC", isDirectory: true)
            .appendingPathComponent("hosts.json", isDirectory: false)
    }

    // MARK: Queries

    func reload() {
        do {
            let summaries = try registry.summaries()
            profiles = try registry.list().sorted {
                $0.displayTitle.localizedCaseInsensitiveCompare($1.displayTitle) == .orderedAscending
            }
            storedCredentialIDs = Set(summaries.filter(\.hasStoredCredential).map(\.id))
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = Self.describe(error)
        }
    }

    func hasStoredCredential(_ profile: RemoteHostProfile) -> Bool {
        storedCredentialIDs.contains(profile.id)
    }

    /// Vault items the editor can bind to (only populated while the vault is unlocked).
    var vaultKeyCandidates: [String] {
        guard let vault, vault.isUnlocked else { return [] }
        let names = vault.records.filter { !$0.isDeleted }.map { $0.envKey ?? $0.title }
        return Array(Set(names)).sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    // MARK: Mutations

    @discardableResult
    func save(profile: RemoteHostProfile, credential: RemoteCredentialChange) -> Bool {
        do {
            switch credential {
            case .keep:
                try registry.save(profile: profile, password: nil)
            case let .set(password):
                try registry.save(profile: profile, password: password)
            case .clear:
                try registry.save(profile: profile, password: nil)
                try registry.credentialStore.deletePassword(for: profile.id)
            }
            reload()
            return true
        } catch {
            lastErrorMessage = Self.describe(error)
            return false
        }
    }

    func delete(_ profile: RemoteHostProfile) {
        do {
            try registry.delete(id: profile.id)
            probeStates[profile.id] = nil
            reload()
        } catch {
            lastErrorMessage = Self.describe(error)
        }
    }

    func markConnected(_ id: UUID) {
        do {
            try registry.markConnected(id: id)
            reload()
        } catch {
            lastErrorMessage = Self.describe(error)
        }
    }

    // MARK: Probe

    /// Runs a credential-free probe for a saved profile and records banner + security types.
    func probe(_ profile: RemoteHostProfile) async {
        probeStates[profile.id] = .running
        let state = await Self.runProbe(host: profile.host, port: profile.port)
        probeStates[profile.id] = state
        if case let .succeeded(result) = state {
            do {
                try registry.recordProbe(
                    id: profile.id,
                    banner: result.protocolBanner,
                    securityTypes: result.offeredSecurityTypes
                )
                reload()
            } catch {
                lastErrorMessage = Self.describe(error)
            }
        }
    }

    /// Probes an arbitrary endpoint (editor draft). Never sends credentials.
    static func runProbe(host: String, port: UInt16) async -> RemoteProbeState {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .failed("Enter a host first.") }
        do {
            return .succeeded(try await RFBServerProbe.probe(host: trimmed, port: port))
        } catch {
            return .failed(describe(error))
        }
    }

    // MARK: Credentials

    /// Resolves the session password. A bound vault key is authoritative and fails closed while
    /// the vault is locked; it never falls back to a Keychain copy.
    func resolvePassword(for profile: RemoteHostProfile) async throws -> String {
        if let name = profile.vaultKeyName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            guard let vault, vault.isUnlocked else { throw RemoteCredentialError.vaultLocked(name) }
            let active = vault.records.filter { !$0.isDeleted }
            guard let record = active.first(where: { $0.envKey == name }) ?? active.first(where: { $0.title == name }) else {
                throw RemoteCredentialError.vaultKeyNotFound(name)
            }
            return try await vault.reveal(id: record.id)
        }
        guard let password = try registry.loadPassword(for: profile.id) else {
            throw RemoteCredentialError.missingPassword
        }
        return password
    }

    private static func describe(_ error: any Error) -> String {
        if let error = error as? LocalizedError, let description = error.errorDescription {
            return description
        }
        return String(describing: error)
    }
}

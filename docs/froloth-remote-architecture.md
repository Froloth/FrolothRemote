# FrolothRemote Architecture

Status: draft, waves 1 + 2 implemented on their branches. Supersedes nothing; extends
[`v2-architecture-design.md`](v2-architecture-design.md).

Legend: **[impl]** exists in this branch · **[wave 1]** vault compat + remote host domain/storage
(`feat/vault-compat-domain`) · **[wave 2]** `RFBKit` probe/trust policy, CLI/MCP remote commands
(`feat/cli-mcp-remote`), iOS/Xcode integration (`feat/ios-remote-client`) · **[planned]** not yet written.

Wave 2 verification state: CLI/MCP and the `RFBServerProbe` live probe are verified on
`feat/cli-mcp-remote`. The iOS/Xcode integration is **integrated in the Wave 2 branch
(`feat/ios-remote-client`) and pending final merged verification**; this branch did not build or run
it (`not measured`).

## 1. Project evolution

`oozoofrog/kc-secret` started as a Keychain-backed CLI that injects secrets into agent processes
without exposing plaintext to the agent. It grew an encrypted vault, a daemon with capability
leases, host permission gates, cross-device approval (Mac / iPhone / Watch), and a zero-plaintext
MCP server.

`Froloth/FrolothRemote` keeps that core and adds remote control of Macs (RFB/VNC with Apple ARD
auth) on top of the same trust fabric. The rule for the rename: **no existing secret, master key,
device identity, or saved host may become unreachable.** Module names (`KcSecret*`) and the
`io.kc-secret.cli` Keychain namespace are therefore kept as-is; new names are additive aliases.

## 2. Layers

```
┌─────────────────────────────────────────────────────────────────────┐
│ L3 Remote Control   RFBKit (RFB 3.8, Metal) · iOS/iPadOS viewer ·     │
│                     CLI/MCP host probe & registry                     │
├─────────────────────────────────────────────────────────────────────┤
│ L2 Auth & Trust     P-256 device keys · CloudKit + Swiftail P2P       │
│                     any-one-device-wins approval · ARD/Tailscale      │
│                     trust policy · Keychain credential isolation      │
├─────────────────────────────────────────────────────────────────────┤
│ L1 Secret Vault     KcSecretDomain/Crypto/Storage · DaemonService ·   │
│                     capability leases · host gates · zero-plaintext   │
│                     MCP                                               │
└─────────────────────────────────────────────────────────────────────┘
```

Lower layers never import upper layers. `Packages/KcSecretShared` stays zero-dependency
(Foundation, Security, CryptoKit only) and builds for macOS 15+, iOS 18+, watchOS 11+.

### Layer 1 — Agentic security & secret vault [impl]

| Component | Location | Role |
|---|---|---|
| `KcSecretDomain` | `Packages/KcSecretShared/Sources/KcSecretDomain` | Pure value types: policies, records, redaction, service namespace resolution. |
| `KcSecretCrypto` | `.../KcSecretCrypto` | Envelope encryption, device keys, WebAuthn/TOTP verification. |
| `KcSecretStorage` | `.../KcSecretStorage` | `EncryptedVaultStore` (v2, 0600 file, per-record DEKs), Keychain stores, migration. |
| `DaemonService` | `Sources/KcSecretMacRuntime/DaemonService.swift` | Unix-socket IPC broker; enforces approvals, audit log, lease cache. |
| Capability leases | `CapabilityLeaseRegistry.swift`, `PermanentLeaseStore.swift` | Time-boxed or permanent, caller-bound grants; no secret leaves the broker without one. |
| Host gates | `HostGateBroker.swift` | Ephemeral E2EE approval for privileged host actions (e.g. sudo), password zeroized after use. |
| Zero-plaintext MCP | `MCPServer.swift` | Tools return metadata and redacted output only; secrets are injected into child processes, never into JSON-RPC replies. |

### Layer 2 — Authentication & trust [impl, extended in wave 1]

- **Device identity.** Each device holds a P-256 key (Secure Enclave where available); approvals are
  signed and verified against the paired device set.
- **Approval transport.** CloudKit and Swiftail (Tailscale-compatible P2P) carry the same signed
  request. `ApprovalArbiter` commits the first valid decision from any paired device and dismisses
  the rest ("any one device wins"); late votes are ignored.
- **Remote host trust policy [wave 1].** `RemoteTrustRequirement` on each `RemoteHostProfile`:
  - `strict_ard` (default): only RFB security type 30 (Apple Remote Desktop, DH + macOS account).
  - `allow_legacy_vnc`: additionally accept type 2 (DES challenge). Explicit opt-in only.
  - `allow_unauthenticated`: accept type 1. Explicit opt-in only.
  - `requireTailscalePeer` (default `true`): the client refuses endpoints that
    `RemoteHostAddressClassifier.isTailscaleHost` does not classify as tailnet
    (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`). Classification is syntactic only; it
    does not prove the packet path. Enforcement belongs in L3 before the RFB handshake [planned];
    wave 1 provides the model and classifier only.
- **Credential isolation [wave 1].** `KeychainRemoteCredentialStore` keeps RFB passwords in
  Keychain service `io.froloth.remote.vnc-credentials`, account = profile UUID,
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (not synced, not in backups). Profiles may
  instead bind `vaultKeyName` to an `EncryptedVaultStore` record so the password is subject to vault
  policy and leases.

### Layer 3 — Remote control

| Component | State | Notes |
|---|---|---|
| `RemoteHostProfile`, `RemoteHostSummary`, `RemoteAuthKind`, `RemoteTrustRequirement`, `RemoteHostAddressClassifier` | [wave 1] `KcSecretDomain/RemoteHostProfile.swift` | Platform-neutral model shared by CLI, MCP, iOS, Mac. |
| `RemoteHostRegistry` | [wave 1] `KcSecretStorage/RemoteHostStore.swift` | Non-secret profiles in `~/Library/Application Support/FrolothRemote/remote-hosts.json` (0600, atomic rename, `{schemaVersion, profiles}`). |
| `Packages/RFBKit` | [wave 2] | Pure Swift 6 RFB 3.8 client: version/security negotiation, ARD type 30, framebuffer decoding. `RFBServerProbe` (credential-free) and `RFBTrustPolicy` are consumed by the CLI/MCP; wired into the root `Package.swift` for `KcSecretCore`, `KcSecretMacRuntime`, and tests. |
| iOS/iPadOS viewer (`KCSecretIOS`) | [wave 2] integrated in `feat/ios-remote-client`; pending final merged verification | Uses RFBKit + `RemoteHostRegistry`; approvals via L2. Not built or run by the CLI/MCP branch. |
| CLI `remote …` | [wave 2] `Sources/KcSecretCore/Command.swift` (`RemoteSubcommand`), `RemoteCommandHandler.swift` | `remote probe`, `remote hosts list/add/remove`, `remote status`; on both binaries. Injectable `RemoteHostRegistry` + probe closure for deterministic tests. |
| MCP `list_remote_hosts`, `probe_remote_host` | [wave 2] `MCPServer.swift` | Zero-plaintext JSON; no daemon round-trip. A probe records `lastProbeBanner` / `lastProbeSecurityTypes` on a matching saved profile. |

CLI/MCP behaviour notes:

- `remote probe` output: `protocol_banner`, `offered_security_types`, `supports_apple_ard`, `allows_weak_vnc`,
  `allows_unauthenticated`, `is_tailscale_host`, `latency_ms`, `satisfies_strict_ard`
  (`supportsAppleARD && !allowsWeakVNC && !allowsUnauthenticated`).
- `remote hosts add` never accepts a password (`--password` → `secretPassedAsArgument`, exit 2). `--auth vnc` /
  `--auth none` require an explicit matching `--trust`; non-Tailscale hosts require `--allow-non-tailscale`
  (profile `requireTailscalePeer = false`).
- `remote hosts remove` resolves via `profile(matchingHostOrName:)` and deletes the Keychain credential with the profile.

## 3. Backward compatibility & migration

### 3.1 Vault / Keychain service namespace [wave 1]

`KcSecretServiceDefaults.resolvedService` resolution order:

1. `FROLOTH_REMOTE_SERVICE` (trimmed, non-empty)
2. `KC_SECRET_SERVICE` (trimmed, non-empty)
3. `io.kc-secret.cli` (`defaultService`, unchanged)

`defaultService` is deliberately not renamed: `.vault-master`, `.vault-keyring`,
`.device-identity`, `.auth`, and `.permanent-leases` Keychain services are derived from it.
`io.froloth.remote.cli` (`frolothService`) is available as an explicit opt-in.

Legacy secret lookup uses `resolvedLegacyServices` — ordered, de-duplicated:
`[resolved, io.kc-secret.cli, dev.oozoofrog.kc-secret]`.

```
MigratingSecretStore.withDefaultLegacyFallback(primary: vault)
  primary: EncryptedVaultStore (v2)
  legacy:  MultiServiceKeychainStore
             ├─ KeychainSecretStore(resolved)
             ├─ KeychainSecretStore("io.kc-secret.cli")
             └─ KeychainSecretStore("dev.oozoofrog.kc-secret")
```

`MultiServiceKeychainStore` semantics: reads return the first hit in priority order; `list()`
merges with earlier-store-wins de-duplication; writes go to `stores[0]` only; `delete` removes the
name from every store so a stale lower-priority copy cannot resurface. `migrateFromLegacy` copies
non-expired items into the vault, purges expired ones, and (with `deleteLegacy`) removes all copies.

### 3.2 Executables

| Item | State |
|---|---|
| `~/.local/bin/kc-secret` | [impl] Remains the canonical install path; all flags and env vars keep working. |
| `froloth-remote` | [wave 2] Second executable target (`Sources/froloth-remote/main.swift`) over the same `KcSecretCore`; same command set, flags, env vars, and exit codes as `kc-secret`. |

Migration path (both are supported; no data migration is needed):

- **Dual binaries:** install `kc-secret` and `froloth-remote` side by side.
- **Alias/symlink:** `ln -sf ~/.local/bin/froloth-remote ~/.local/bin/kc-secret` once `froloth-remote` is installed.

`MigratingSecretStore.withDefaultLegacyFallback` is wired into `AppRunner` (CLI) and `KCSecretMacApp`, so
both binaries and the Mac app read and migrate every legacy service listed in §3.1.

### 3.3 PadVNC migration [wave 1]

- **Hosts.** `RemoteHostRegistry(legacyPadVNCStorageURL:)` reads the PadVNC file (bare JSON array)
  when the primary file is absent. The first mutation writes the primary file; the PadVNC file is
  never modified. Legacy records (`id, name, host, port, authKind, username, lastConnectedAt`)
  decode with secure defaults: `strict_ard`, `requireTailscalePeer = true`, `vaultKeyName = nil`.
  Dates accept both Foundation-default `Double` and ISO-8601.
- **Credentials.** `KeychainRemoteCredentialStore` reads `io.froloth.remote.vnc-credentials` then
  `dev.oozoofrog.PadVNC.credentials`. A save writes the primary service and deletes the PadVNC copy;
  a delete clears both.

## 4. Security invariants

1. **No plaintext at rest outside Keychain / vault.** Remote passwords never enter
   `remote-hosts.json`, `UserDefaults`, logs, or `RemoteHostSummary`. Verified by
   `RemoteHostDomainTests.registryCRUDAndZeroPlaintext` (byte search over the persisted file and
   the encoded summaries).
2. **Metadata paths do not touch secrets.** `RemoteHostSummary.hasStoredCredential` uses an
   attributes-only Keychain query (`kSecReturnAttributes`), never `kSecReturnData`.
3. **File permissions.** Registry and vault files are `0600`; registry directory created `0700`;
   writes are temp-file + `rename(2)`.
4. **Secure defaults on decode.** Missing or unknown trust fields resolve to the most restrictive
   option, never the most permissive.
5. **Weak auth is opt-in per host.** RFB type 2 / type 1 require an explicit
   `RemoteTrustRequirement` change on that profile.
6. **No Keychain namespace drift.** Renames are additive; `io.kc-secret.cli` stays the default
   derivation root.

### 4.1 Live verification topology

Values below were supplied by the lead for this wave. They were **not measured** by this branch.

| Property | Value |
|---|---|
| Host | `oozoofrog-macmini` |
| Tailscale address | `100.112.88.120:5900` (inside `100.64.0.0/10`) |
| RFB banner | `RFB 003.889` (Apple Screen Sharing) |
| Offered security types | `[30, 33, 36, 35]` (30 = ARD; 33/35/36 Apple-specific) |
| VNC type 2 | Disabled on the host |
| macOS Application Firewall | Active |

Expected client behaviour against this host with default profile settings: Tailscale check passes,
type 30 is selected, handshake proceeds; if a future probe shows type 2 only, `strict_ard` refuses.

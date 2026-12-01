# kc-secret

`kc-secret` v2 is an **Agent-First, Multi-Device Secret Vault & Secure Handoff Service** for macOS, iOS, and AI coding agents.

It combines:
- **`kc-secret` CLI**: Injects secrets into child processes via env vars, anonymous pipe FDs, or stdin with real-time `[REDACTED]` output filtering and structured `--json` agent contracts.
- **`KCSecretMac` (macOS Menu Bar App)**: Native SwiftUI `MenuBarExtra` vault manager, real-time Touch ID / Apple Watch / macOS system password approval cards, same-UID `0600` Unix Domain Socket IPC daemon, and in-process [`Swiftail`](https://github.com/oozoofrog/Swiftail) tailnet node.
- **`KCSecretIOS` (iOS Native App)**: Native SwiftUI iPhone app (`Apps/KCSecretIOS`) with Face ID unlock, encrypted Vault, Secure Enclave P-256 device pairing (`SwiftailPairing` + 6-digit SAS), one-tap remote Mac approvals, and optional CloudKit Private DB E2EE sync.

## Security Model & Invariants

1. **Zero Secret Exposure to Agents**: CLI never accepts raw secrets in `argv` or piped `--stdin`, never writes plaintext secrets to disk or temp files, and never prints secret values in stdout, stderr, `--json` output, or audit logs.
2. **Real-Time `[REDACTED]` Stream Filtering**: `RedactingProcessExecutor` launches child processes via `posix_spawnp` (`POSIX_SPAWN_CLOEXEC_DEFAULT`), zeroizes injected environment buffers with `memset_s`, and streams stdout/stderr through `StreamRedactor` across arbitrary chunk boundaries.
3. **Envelope-Encrypted Vault**: Each secret is encrypted with a per-item random 256-bit DEK (AES-256-GCM + AAD binding) wrapped by a Keychain-stored 256-bit Master Key. `list`, `status`, and `metadata()` never decrypt secret payloads.
4. **Local + Remote Owner Approval**:
   - **Local Mac**: `LocalAuthentication` (`LAPolicy.deviceOwnerAuthentication` — Touch ID / Apple Watch / macOS login password). Standard keys support a 5-minute session cache; `--once` and `.strict` keys always require fresh approval.
   - **Remote iPhone / Browser**: In-process `Swiftail` (WireGuard + DERP + MagicDNS + `SwiftailCertificates` ACME `ts.net` HTTPS + `SwiftailLoopback`) with Secure Enclave P-256 device keys or WebAuthn FIDO2 Passkeys (ES256/CBOR/COSE) and URL `#pk=` fragment-pinned X25519 E2EE.
   - **Optional Remote macOS System Password Fallback**: **OFF by default**. When opted-in via `KCSecretMac` Settings, enforces E2EE transport, OpenDirectory verification, `memset_s` zeroization, exponential backoff (2s → 5s → 15s → 30s), and a 15-minute global lockout after 5 consecutive failures (clearable early only via local Mac Touch ID).
   - **Legacy TOTP (`kc-secret auth`)**: Deprecated in v2 in favor of Passkey, iPhone Device Key, and macOS system authentication.

## Requirements

- **macOS 15+** / **iOS 18+**
- **Swift 6.0+** toolchain (Xcode 16+)

## Build & Test

```sh
# Run full unit & integration test suite
swift test

# Build release binaries (kc-secret CLI + KCSecretMac menu bar app)
swift build -c release

# Optional: build KCSecretIOS for iOS 18+ Simulator
xcodebuild -project Apps/KCSecretIOS/KCSecretIOS.xcodeproj \
  -scheme KCSecretIOS \
  -destination 'generic/platform=iOS Simulator' \
  CODE_SIGNING_ALLOWED=NO build
```

For signed iOS device builds, copy `Apps/KCSecretIOS/Config.xcconfig.example` to `Apps/KCSecretIOS/Config.xcconfig` and fill in your own Apple Developer Team ID.

## Quick Start

### 1. Diagnostics & v0.1 Migration

```sh
kc-secret doctor --json
kc-secret migrate          # Migrate legacy v0.1 Keychain items into the v2 encrypted Vault
```

### 2. Local & Remote Secret Entry

```sh
# Native macOS secure prompt (or KCSecretMac menu bar app when running)
kc-secret request OPENAI_API_KEY --gui --reason "Run local integration tests"

# Ephemeral one-time secret with 5-minute TTL
kc-secret request DEPLOY_TOKEN --gui --ttl 300 --once --reason "Single release upload"

# Remote E2EE Passkey handoff over Swiftail
kc-secret request DEPLOY_TOKEN --remote --json --reason "Approve remote deploy"

# Interactive no-echo TTY prompt or clipboard import
kc-secret set GEMINI_API_KEY
kc-secret import-clipboard GEMINI_API_KEY --prefix AIza
```

### 3. Secret Delivery (`kc-secret run`)

```sh
# Inject as environment variables
kc-secret run -k OPENAI_API_KEY -- swift test
kc-secret run --env API_TOKEN=MY_API_KEY -- your-cli --flag

# Inject via anonymous read-only pipe FD (no temp files)
kc-secret run --fd SECRET_FD=MY_TOKEN -- sh -c 'my-tool --token-file "/dev/fd/$SECRET_FD"'

# Inject via child stdin pipe
kc-secret run --stdin-secret MY_TOKEN -- my-tool --token-stdin

# Request remote iPhone Face ID / Passkey unlock
kc-secret run --remote --json -k DEPLOY_TOKEN -- ./deploy.sh
```

### 4. Agent-First Integration

AI coding agents can self-discover the CLI contract via:
```sh
kc-secret agent-guide --json
```
Or load the bundled agent skill at [skills/kc-secret/SKILL.md](skills/kc-secret/SKILL.md).

## Architecture

See [docs/v2-architecture-design.md](docs/v2-architecture-design.md) for the full v2 architecture, SwiftPM module boundaries (`KcSecretDomain`, `KcSecretCrypto`, `KcSecretStorage`, `KcSecretProtocol`, `KcSecretMacRuntime`, `KcSecretCore`), and security model.

## License

MIT. See [LICENSE](LICENSE).

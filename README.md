<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/banner-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/media/banner-light.png" />
    <img alt="RemoteSudo — Zero-Plaintext Secret Broker &amp; Mac Remote Control" src="docs/media/banner-dark.png" width="100%" />
  </picture>
</p>

<p align="center">
  <img alt="RemoteSudo Mac &amp; iPhone Demo" src="docs/media/demo-mac-iphone.gif" width="100%" />
</p>

# RemoteSudo

RemoteSudo keeps the full `kc-secret` zero-plaintext secret broker and adds **remote control of Macs** (RFB 3.8 with Apple Remote Desktop auth over Tailscale) on the same trust fabric. Two CLI binaries ship from one codebase and one command set:

| Binary | Role |
|---|---|
| `remote-sudo` | RemoteSudo CLI (new name). |
| `kc-secret` | Original name. Fully compatible: every subcommand, flag, env var, exit code (`0`..`8`) and Keychain service keeps working. |

Architecture, layers, and wave status: [docs/remote-sudo-architecture.md](docs/remote-sudo-architecture.md).

### Change the Mac display resolution from an iPhone or iPad

1. Pair the devices in RemoteSudo. On the Mac, open **기기 및 원격 제어** and turn on **페어링한 기기에서 주 모니터 해상도 변경 허용**. This setting lasts until you turn it off or quit the app.
2. On the paired device, open **화면 제어 → 화면 크기 → Mac 해상도 변경** and authenticate. Choose a supported mode. A lower, non-HiDPI mode can reduce the number of pixels sent over the network.
3. Check the actual Mac screen and select **이 해상도 유지** within 30 seconds. Choose **이전 해상도로 복원** or let the timer expire to undo the change. If screen sharing disconnects during the change, wait for the Mac app to restore the original mode and reconnect.

This changes the physical main display. For local zoom, use **전체 보기** or **화면 채우기** instead. The Mac listener uses TCP 49583 while enabled. Requests and replies are signed with paired device keys. Use a trusted network or Tailscale because the display metadata itself is not encrypted.

### Remote commands (`remote-sudo remote …`, also `kc-secret remote …`)

```sh
remote-sudo remote probe 100.112.88.120 --json     # credential-free RFB probe: banner, security types, ARD/VNC flags, latency, satisfies_strict_ard
remote-sudo remote hosts list --json               # zero-plaintext host summaries
remote-sudo remote hosts add --name "Mac mini" --host 100.112.88.120 --username me   # strict_ard by default
remote-sudo remote hosts remove "Mac mini"         # deletes the profile and its Keychain credential
remote-sudo remote status --json                   # host count, default trust, legacy Keychain service chain, binaries
```

Passwords are never accepted on argv (`--password` exits 2). Weaker auth is opt-in per host (`--auth vnc --trust allow_legacy_vnc`), and non-Tailscale hosts need `--allow-non-tailscale`.

### One-time approvals and pairing invitations

Run RemoteSudo on the Mac and pair an iPhone or iPad first. For approvals, use the trusted Developer ID–signed `io.remotesudo.cli` binary with the hardened runtime enabled. A `kc-secret` symlink to that binary also works.

```sh
remote-sudo auth request --method confirm --service "Build service" --action "Approve release" --challenge-sha256 "$CHALLENGE_SHA256" --ttl 60 --json
remote-sudo auth request --method pair_qr --service "Design Studio" --action "Pair iPhone" --qr-stdin --comparison-code "$PUBLIC_CODE" --json < pairing.png
remote-sudo auth invite --provider design-studio --json
```

- **`request_remote_auth`** takes `method` (`sign_in`, `pair_qr`, `confirm` or `custom`), public labels `service` and `action`, and `challengeSHA256` (64 lowercase hex digits from a fresh challenge). `ttlSeconds` is 1–120, default 120. Supply a public six-digit `comparisonCode` for `pair_qr`. The CLI can hash the QR locally from piped text, PNG or JPEG input. Keep raw QR contents, private URLs, one-time passwords and credentials out of MCP and command arguments. The daemon immediately consumes one signed iPhone or iPad approval for the exact request. The caller performs the approved action separately. Local prompts, Watch approvals and cached grants cannot satisfy this request.
- **`send_remote_pairing_invite`** takes only `provider`. On explicit user request, RemoteSudo delivers the registered app’s pending invitation to a paired iPhone or iPad. The owner has up to 120 seconds to acknowledge receipt. Design Studio requires remote pairing approvals enabled on this Mac and a pinned approver. Only that device can acknowledge a Studio invitation. A successful response has `delivered: true` and `approved: false`. Pairing still needs the owner’s approval.

In the iOS development build 65, accepting a Design Studio or Cydeck live invitation in the inbox or notification opens Design Studio once this device saves the response. Dismissing the notification or responding on another device does not open a link. To reopen or copy a valid link, go to **승인 → 받은 초대**. The app keeps up to five invitations in memory until they expire, the user explicitly locks RemoteSudo, or the app process exits. Other providers support copying the address only. Opening an approval URL alone cannot select a response. The app checks the notification extension’s selection in the shared keychain against the current request and challenge, and returns to manual review after 45 seconds.

Register each provider at `~/Library/Application Support/kc-secret/PairingProviders/<provider>.json` with exactly `service`, `route`, `port` and `invitation`. The invitation file path must be absolute. Use private directories (0700) and files (0600) with no symlinks. A standard invitation supplies `host` (Tailscale IPv4), `port`, `ticket` (64 lowercase hex digits) and `expiresAt` (ISO 8601, within five minutes). For Design Studio use `design-workbench://remote-pair`, port `4749` and the expanded path to `~/Library/Application Support/design-workbench/remote-pair/status.json`. Open a fresh, unused pairing window in Studio before sending.

`kc-secret` v3 is an **Any-One-Device-Wins, Zero-Plaintext Secret Broker & Multi-Device Vault** across macOS, iPhone/iPad, Apple Watch, WebAuthn Passkeys, AI coding agents (CLI & MCP), and human recipients.

## Core Architecture

1. **Any-One-Device-Wins Multi-Device Approval (`ApprovalArbiter` + `HybridApprovalOrchestrator`)**:
   - Broadcasts simultaneous approval prompts across same-Apple-Account devices (`RemoteSudoMac` (`RemoteSudo.app`), `RemoteSudoIOS`, multi-Mac, standalone `RemoteSudoWatch`, and live WebAuthn Passkey sessions) over **CloudKit Private DB** (`VaultZone` + `ApprovalRelayZone`, `.ifServerRecordUnchanged` atomic CAS, APNs/NSE) and **Swiftail** P2P.
   - The first cryptographically valid P-256 hardware-signed terminal decision (`approve` / `deny`) wins immediately, dismisses all losing devices, and ignores late arrivals.
   - Short-lived session caching is scoped by `(callerIdentityDigest, action, domain, command)` and enabled ONLY by explicit approval-card opt-in (disabled automatically for `.strict`, `--once`, `Sealed Drop`, and shell/interpreter invocations).

2. **Zero-Key-When-Locked (`HPKEDEKCrypto` + UUID Keyring)**:
   - Master keys sync via iCloud Keychain (`kSecAttrSynchronizable`) using an append-only UUID keyring (`vault-mk.<keyID>`).
   - While a Mac is locked, cached master keys are evicted (`evictCachedKeys()`) and active leases are revoked.
   - When approved remotely while locked, the authenticating iPhone/iPad/Watch unwraps **only** the requested item's 32-byte DEK, seals it with **RFC 9180 HPKE** (`Curve25519_HKDF_SHA256`, `HKDF_SHA256`, `AES_GCM_256`) to the Mac's per-request ephemeral X25519 public key, and binds the WYSIWYS canonical request transcript.

3. **Zero-Plaintext Agent Delivery (`DaemonService` Broker + Capability Leases + MCP)**:
   - CLI ↔ Daemon IPC uses `0700`/`0600` Unix Domain Sockets with `lstat` symlink protection and bidirectional **`LOCAL_PEERTOKEN` (`audit_token_t`) + `SecCodeCopyGuestWithAttributes` + process lineage** mutual authentication.
   - **`kc-secret run`** executes subprocesses inside the broker daemon and returns only `[REDACTED]` stdout/stderr. Plaintext secrets never cross `ipc.sock`.
   - **Capability Leases** (`issue`, `delegate`, `revoke`, `exec`, `http`) issue opaque `lease_id` handles with monotonic `ContinuousClock` TTLs, atomic parent-budget debiting on delegation, and cascading subtree revocation.
   - **`kc-secret mcp`** runs a JSON-RPC 2.0 stdio MCP server exposing 15 zero-plaintext tools (`list_secrets`, `secret_status`, `request_secret_from_owner`, `request_lease`, `delegate_lease`, `revoke_lease`, `http_request_with_lease`, `exec_with_lease`, `create_sealed_drop`, `list_pending_host_gates`, `request_host_gate_approval`, `request_remote_auth`, `send_remote_pairing_invite`, plus the remote tools `list_remote_hosts` and `probe_remote_host`, which need no daemon).
   - **Fail-Closed CLI**: Refuses unbrokered execution when the `RemoteSudo` Mac app is unreachable (`exit 8`) unless explicitly opted in with `--standalone-local` + mandatory `LocalAuthentication`.

4. **`login.keychain-db` Bridge & E2EE Sealed Drops**:
   - Allowlisted `login.keychain-db` items mirror into the E2EE Vault while unlocked (`kSecReturnAttributes` zero-popup drift detection; completely blocked when Mac is locked).
   - 1-time E2EE Sealed Drops (`external_human_link` preview-safe `GET` + atomic single-consume `POST /drop/<id>/claim` with URL `#k=` fragment keys, and `known_peer_hpke`) allow sharing outside the local broker—including standalone from iPhone while Mac is offline.

5. **Cross-Platform Targets (`Packages/KcSecretShared` + `Apps/`)**:
   - **`Packages/KcSecretShared`**: Zero-dependency shared Swift package targeting **macOS 15+**, **iOS 18+**, and **watchOS 11+** (`KcSecretDomain`, `KcSecretCrypto`, `KcSecretStorage`, `KcSecretProtocol`).
   - **`Apps/RemoteSudo/RemoteSudo.xcodeproj`** (unified Xcode JSON project, `project.xcproj`) contains all app targets (shared schemes `RemoteSudoMac`, `RemoteSudoIOS`, `RemoteSudoWatch`):
     - **`RemoteSudoMac`** (`RemoteSudo.app`): Signed macOS menu-bar `.app` bundle (Multi-Mac cross-approval, Vault manager, `login.keychain-db` bridge, Capability Lease controls, Swiftail & live WebAuthn HTTP server).
     - **`RemoteSudoIOS`**: iPhone/iPad app (`TARGETED_DEVICE_FAMILY = 1,2`) bundling `RemoteSudoNSE` (`UNNotificationServiceExtension` with locked-keychain `-25308` fallback), `RemoteSudoNCE` (`KC_SECRET_APPROVAL` notification content extension), embedded standalone-capable `RemoteSudoWatch` (`watchOS 11+`, `WKRunsIndependentlyOfCompanionApp = true`, `CloudKit` + bidirectional `WCSession`), and offline Sealed Drop creation.

## Requirements & OSS Clean Build

- **macOS 15+** / **iOS 18+** / **watchOS 11+**
- **Swift 6.0+** toolchain (Xcode with JSON `project.xcproj` support)

Every OSS build works out of the box with zero personal Apple Developer Team IDs via `Base.xcconfig` (`Apps/RemoteSudo/Config.xcconfig` is gitignored). OSS defaults: `BUNDLE_ID_PREFIX = io.remotesudo`, `ICLOUD_CONTAINER_IDENTIFIER = iCloud.io.remotesudo.vault`, `KEYCHAIN_ACCESS_GROUP = io.remotesudo.shared`:

```sh
# 1. Build cross-platform shared package (macOS / iOS / watchOS)
swift build --package-path Packages/KcSecretShared

# 2. Run full SwiftPM test suite & build CLI (`kc-secret`, `remote-sudo`) + SwiftPM `KCSecretMac` targets
swift build && swift test

# 3. Build unified Xcode project targets (no personal Team ID required on Simulator/unsigned macOS)
xcodebuild -project Apps/RemoteSudo/RemoteSudo.xcodeproj -scheme RemoteSudoMac -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO build

xcodebuild -project Apps/RemoteSudo/RemoteSudo.xcodeproj -scheme RemoteSudoIOS -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
xcodebuild -project Apps/RemoteSudo/RemoteSudo.xcodeproj -scheme RemoteSudoWatch -destination 'generic/platform=watchOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

For signed hardware deployment with personal iCloud Keychain & CloudKit entitlements, copy `Apps/RemoteSudo/Config.xcconfig.example` to `Apps/RemoteSudo/Config.xcconfig` (gitignored) and set `DEVELOPMENT_TEAM` and the bundle IDs.

Upgrading an existing `kc-secret` / `FrolothRemote` install in place: keep your existing `ICLOUD_CONTAINER_IDENTIFIER` and `KEYCHAIN_ACCESS_GROUP` in `Config.xcconfig` to retain access to your existing CloudKit vault and Keychain items. `remote-sudo://`, `froloth-remote://`, and legacy `kc-secret://` URL schemes are all registered by the Mac and iOS apps.

## Agent Discovery

Run `remote-sudo agent-guide --json` (or `kc-secret agent-guide --json`) or load [skills/kc-secret/SKILL.md](skills/kc-secret/SKILL.md).

## License

MIT. See [LICENSE](LICENSE).

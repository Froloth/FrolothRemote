---
name: kc-secret
description: Zero-plaintext secret brokering, Capability Leases, MCP server integration, and Any-One-Device-Wins multi-device approval across Mac, iPhone/iPad, Apple Watch, and WebAuthn Passkey.
---

# kc-secret v3 Agent Usage Guide

## Golden Rule (Security Invariant)
**NEVER ask the user to paste an API key, token, or password into chat, and NEVER request raw secret bytes across IPC or MCP.**
Use `kc-secret mcp` or `kc-secret lease` / `kc-secret run` so all plaintext stays inside the `KCSecretMac` broker daemon (`LOCAL_PEERTOKEN` + `SecCode` mutual auth) or inside an E2EE Vault.

## Standard Agent Workflows

### A. Zero-Plaintext MCP Server (`kc-secret mcp`)
Launch `kc-secret mcp` as a stdio MCP tool server exposing 9 zero-plaintext tools:
- `list_secrets` — metadata, domains, masked previews (never plaintext)
- `secret_status` — key availability & auth policy without decryption
- `request_secret_from_owner` — prompts owner out-of-band to provide a missing key
- `request_lease` — requests an owner-approved opaque `lease_id` bound to caller identity, allowed keys, binary paths/domains, TTL, max uses, and delegation depth
- `delegate_lease` — attenuates an existing lease to a stricter sub-agent subset (atomically debiting parent uses)
- `revoke_lease` — immediately revokes a lease and cascades revocation across its delegated subtree
- `http_request_with_lease` — executes HTTP inside the broker with credential header injection and redacted body output
- `exec_with_lease` — executes a subprocess inside the broker with env/FD/stdin injection and `[REDACTED]` stdout/stderr
- `create_sealed_drop` — creates an explicit owner-approved 1-time E2EE transfer (`known_peer_hpke` or `#k=` link)

### B. CLI Workflow
1. **Diagnose & inspect metadata (0 plaintext bytes):**
   ```sh
   kc-secret doctor --json
   kc-secret status OPENAI_API_KEY --json
   kc-secret list --json
   ```

2. **Request a secret from the owner (local Mac GUI or remote WebAuthn / Apple device):**
   ```sh
   kc-secret request OPENAI_API_KEY --gui --reason "Run integration tests"
   kc-secret remote-request DEPLOY_TOKEN --ttl 300 --once --json --reason "Approve remote deploy"
   ```

3. **Run commands via the `KCSecretMac` broker:**
   ```sh
   kc-secret run -k OPENAI_API_KEY -- curl https://api.openai.com/v1/models
   kc-secret run --fd SECRET_FD=MY_TOKEN -- sh -c 'my-tool --token-file "/dev/fd/$SECRET_FD"'
   kc-secret run --stdin-secret MY_TOKEN -- my-tool --token-stdin

   # Offline OSS fallback (fails closed without LocalAuthentication)
   kc-secret run --standalone-local -k OPENAI_API_KEY -- /usr/bin/env
   ```

4. **Capability Leases & `login.keychain-db` Bridge:**
   ```sh
   kc-secret lease issue --keys API_KEY --http-domain api.github.com --uses 3 --ttl 300 --max-depth 1 --json
   kc-secret lease http <LEASE_UUID> --key API_KEY --domain api.github.com --url https://api.github.com/user --json
   kc-secret lease revoke <LEASE_UUID> --json

   kc-secret bridge enroll --key STRIPE_LIVE --service api.stripe.com --account ops --class genp --json
   kc-secret bridge sync-drift --json
   kc-secret drop create DEPLOY_TOKEN --mode link --hint "bob@example.com" --json
   ```

## Deterministic Exit Codes (`AgentExitCode`)
- `0`: Success
- `1`: General error
- `2`: Invalid CLI usage / invalid key name / domain mismatch
- `3`: `missing_secret`
- `4`: `secret_expired`
- `5`: `approval_denied` / `lease_denied`
- `6`: `approval_timeout`
- `7`: `auth_unavailable` (`--standalone-local` missing authorizer / no remote channel)
- `8`: `daemon_unavailable` (`KCSecretMac` unreachable without `--standalone-local`, or mutual `LOCAL_PEERTOKEN` server mismatch)

## Self-Discovery
Run `kc-secret agent-guide --json` for the machine-readable contract.

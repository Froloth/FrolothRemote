---
name: kc-secret
description: Securely request, verify, and inject secrets for AI coding agents on macOS/iOS using kc-secret v2 without ever exposing secret values in chat history, logs, argv, or temporary files.
---

# kc-secret v2 Agent Usage Guide

## Golden Rule (Security Invariant)
**NEVER ask the user to paste an API key, token, or password into chat.**
Always use `kc-secret` so secrets stay inside the encrypted Vault / macOS Keychain and are injected directly into child processes with real-time `[REDACTED]` output filtering.

## Standard Agent Workflow

1. **Check environment health (structured JSON, 0 secret bytes):**
   ```sh
   kc-secret doctor --json
   ```
   Inspect `daemon_running`, `local_auth_available`, `swiftail_state`, `legacy_migration_pending`, and follow `next_action`.

2. **Check whether a required key exists (never decrypts secret payloads):**
   ```sh
   kc-secret status OPENAI_API_KEY --json
   kc-secret list --json
   ```
   - Exit `0`: key exists (`masked`, `bytes`, `auth_level`, `one_time`).
   - Exit `3` (`missing_secret`) or `4` (`secret_expired`): follow `next_action` to request the secret from the human owner.

3. **Request a missing secret from the owner:**
   - Local Mac (native dialog / `KCSecretMac` menu bar app):
     ```sh
     kc-secret request OPENAI_API_KEY --gui --reason "Run local integration tests"
     ```
   - Ephemeral one-time secret with TTL:
     ```sh
     kc-secret request DEPLOY_TOKEN --gui --ttl 300 --once --reason "Single release upload"
     ```
   - Remote (iPhone / Passkey E2EE over Swiftail):
     ```sh
     kc-secret request DEPLOY_TOKEN --remote --json --reason "Approve remote deploy"
     ```

4. **Run commands with secret injection and real-time `[REDACTED]` filtering:**
   ```sh
   # Environment variable injection
   kc-secret run -k OPENAI_API_KEY -- swift test
   kc-secret run --env API_TOKEN=MY_API_KEY -- your-cli --flag

   # Anonymous read-only pipe FD (no temp files)
   kc-secret run --fd SECRET_FD=MY_TOKEN -- sh -c 'my-tool --token-file "/dev/fd/$SECRET_FD"'

   # Stdin pipe injection
   kc-secret run --stdin-secret MY_TOKEN -- my-tool --token-stdin

   # Remote iPhone Face ID / Passkey unlock
   kc-secret run --remote --json -k DEPLOY_TOKEN -- ./deploy.sh
   ```

## Deterministic Exit Codes (`AgentExitCode`)
- `0`: Success
- `1`: General error
- `2`: Invalid CLI usage / invalid key name / blocked `argv` or `--stdin` secret
- `3`: `missing_secret` (`--json` mode) -> run `kc-secret request <KEY> --gui`
- `4`: `secret_expired` (`--json` mode) -> request a fresh secret
- `5`: `approval_denied` -> stop and inform the owner that approval was denied
- `6`: `approval_timeout` -> ask the owner whether to retry
- `7`: `auth_unavailable` -> run `kc-secret doctor --json`
- `8`: `daemon_unavailable` -> launch `KCSecretMac` or fall back to standalone mode

## Self-Discovery
Run `kc-secret agent-guide --json` at any time to retrieve the machine-readable command & exit code contract.

# kc-secret

A macOS Keychain secret handoff CLI for AI coding agents — supporting both **local** (TTY / native macOS secure dialog) and **remote/mobile** (out-of-band TOTP-verified one-time web handoff) secret entry, plus **real-time `[REDACTED]` output filtering**.

Secrets are stored directly in your macOS Keychain and injected at the execution boundary (environment variables, anonymous pipe file descriptors, or stdin) so AI agents never see raw secret values in chat history, logs, temporary files, or process arguments.

## Security Model

1. **Zero Secret Exposure to Agents**: Raw secrets are never accepted as CLI arguments (`argv`), never written to disk/temp files, and never printed to stdout/stderr. Commands emit only masked previews (`***` for ≤10 chars, otherwise `<first4>...<last4>`) and byte lengths.
2. **Real-Time Output Redaction (`[REDACTED]`)**: `kc-secret run` launches child processes via `posix_spawnp` and filters both stdout and stderr through a chunk-boundary-safe `StreamRedactor`. Even if a child tool accidentally echoes a secret across arbitrary read buffer boundaries, it is redacted to `[REDACTED]` before reaching the caller.
3. **Owner-Only Local Input (Non-TTY Blocked)**: `set` and `request` block non-TTY piped stdin and `--stdin` flags so agents cannot bypass owner entry. Local entry requires either an interactive no-echo TTY (`readpassphrase` with `RPP_ECHO_OFF` + `memset_s` zeroization) or the native macOS secure dialog (`--gui`, `NSAlert` + `NSSecureTextField`).
4. **Remote/Mobile Owner Verification (Out-of-Band)**:
   - One-time owner enrollment (`kc-secret auth init`, TTY-only) stores a 160-bit RFC 6238 TOTP seed in an isolated Keychain service (`<service>.auth`) compatible with Apple Passwords, 1Password, and any authenticator app.
   - `kc-secret remote-request` binds strictly to loopback (`127.0.0.1`, never `0.0.0.0`), rejects external plaintext `http://` URLs, requires a 256-bit one-time URL token + hidden CSRF token + 6-digit TOTP verification (with replay-step tracking and `Sec-Fetch-Site: cross-site` blocking), burns the session after 5 failed attempts, and shuts down immediately after a single verified submission.
   - The agent only receives `{ "event": "ready", "url": "...", "expires_at": "..." }` and `{ "event": "completed", "ok": true, "key": "...", "masked": "...", "verified_by": "totp" }` — never the secret itself.
5. **Isolated Keychain Namespace & Ephemeral Policies**: Uses Apple's native `Security` framework directly under service `io.kc-secret.cli` (overridable via `KC_SECRET_SERVICE`) with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (no iCloud sync). Supports `--ttl <SECONDS>` automatic expiry/purge and `--once` single-use consumption.

## Requirements

- macOS 14+
- Swift 6.0+ toolchain

## Build & Install

```sh
swift test
swift build -c release
mkdir -p ~/.local/bin
ln -sf "$(pwd)/.build/release/kc-secret" ~/.local/bin/kc-secret
kc-secret --help
```

Ensure `~/.local/bin` is on your `PATH`.

## Usage

### 1. Local Owner Input (`request` / `set` / `import-clipboard`)

```sh
# Native macOS secure dialog (NSSecureTextField) — usable even when triggered from an agent
kc-secret request OPENAI_API_KEY --gui --reason "Run local integration tests"

# Ephemeral one-time secret with 5-minute TTL
kc-secret request DEPLOY_TOKEN --gui --ttl 300 --once --reason "Single release upload"

# Interactive no-echo terminal prompt
kc-secret set GEMINI_API_KEY

# Import from macOS clipboard and immediately clear it
kc-secret import-clipboard GEMINI_API_KEY --prefix AIza
```

### 2. Remote / Mobile Owner Verification (`auth` + `remote-request`)

One-time setup in an interactive terminal on your Mac:

```sh
# Generates a 160-bit TOTP seed in isolated Keychain and prints the otpauth:// URI once
kc-secret auth init --label "my-mac"
kc-secret auth status
```

Add the printed `otpauth://` URI or Base32 key to Apple Passwords, 1Password, or your authenticator app on iPhone.

When working remotely from mobile or another machine:

```sh
# Option A: Via Cloudflare Quick Tunnel (temporary HTTPS tunnel, auto-terminated on completion)
kc-secret remote-request API_TOKEN --tunnel cloudflared --once --ttl 600 --reason "Approve remote deploy" --json

# Option B: Via Tailscale Serve / reverse proxy (HTTPS-only enforced for external hosts)
# (On Mac: tailscale serve --https=443 http://127.0.0.1:8787)
kc-secret remote-request API_TOKEN --port 8787 --public-url https://my-mac.example.ts.net --once --json

# Option C: Loopback-only (for SSH port forwarding: ssh -L 8787:127.0.0.1:8787 host)
kc-secret remote-request API_TOKEN --port 8787 --once --json
```

Open the generated one-time HTTPS link on your iPhone, enter your 6-digit TOTP code + secret, and tap **Verify & Save to Mac Keychain**. The link closes immediately after saving.

### 3. Universal Secret Delivery (`run`)

Child process stdout and stderr are automatically filtered in real time (`[REDACTED]`).

```sh
# Inject Keychain key under a different environment variable name
kc-secret run --secret MY_API_KEY --env API_TOKEN -- your-cli --flag
kc-secret run --env API_TOKEN=MY_API_KEY -- your-cli --flag

# Inject multiple keys directly as matching env vars
kc-secret run -k OPENAI_API_KEY -- swift test
kc-secret run --keys OPENAI_API_KEY,ANTHROPIC_API_KEY -- npm test

# Inject via an anonymous read-only pipe FD (no temp files on disk)
kc-secret run --fd SECRET_FD=MY_TOKEN -- sh -c 'my-tool --token-file "/dev/fd/$SECRET_FD"'

# Inject via child process stdin pipe
kc-secret run --stdin-secret MY_TOKEN -- my-tool --token-stdin
```

### 4. Inspect, List, and Delete

```sh
kc-secret status MY_API_KEY
kc-secret list
kc-secret delete MY_API_KEY
```

- `list` omits `kSecReturnData`, so listing keys and policies (`[once]`, `[expires=...]`) never reads secret payloads.
- Key and environment variable names must match `^[A-Za-z_][A-Za-z0-9_]*$` (exit code `2` if invalid).

## License

MIT — see [LICENSE](LICENSE).

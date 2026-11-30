# kc-secret

`kc-secret` is a macOS Keychain CLI for passing secrets to AI coding agents. It supports local entry through a TTY or native macOS dialog, remote entry through a one-time TOTP-verified web page, and real-time `[REDACTED]` output filtering.

`kc-secret` stores secrets in the macOS Keychain and injects them into child processes through environment variables, anonymous pipe file descriptors, or standard input. AI agents never read raw secret values from chat history, logs, temporary files, or process arguments.

## Security model

1. The CLI never accepts raw secrets as `argv` arguments, never writes them to disk or temporary files, and never prints them to standard output or standard error. Commands print only byte lengths and masked previews. Values up to 10 characters appear as `***`, and longer values appear as `<first4>...<last4>`.
2. `kc-secret run` launches child processes with `posix_spawnp` and filters standard output and standard error through `StreamRedactor`. If a child process prints a secret across read buffer boundaries, `StreamRedactor` replaces it with `[REDACTED]` before the output reaches the caller.
3. `set` and `request` reject piped non-TTY input and `--stdin` flags so agents cannot bypass owner entry. Local entry requires an interactive no-echo TTY using `readpassphrase` with `RPP_ECHO_OFF` and `memset_s` zeroization, or the native macOS dialog enabled by `--gui` using `NSAlert` and `NSSecureTextField`.
4. Remote and mobile entry uses out-of-band TOTP verification.
   - `kc-secret auth init` runs only in a TTY and stores a 160-bit RFC 6238 TOTP seed in a separate `<service>.auth` Keychain service. The seed works with Apple Passwords, 1Password, and standard authenticator apps.
   - `kc-secret remote-request` binds to `127.0.0.1` instead of `0.0.0.0` and rejects external `http://` URLs. Each submission requires a 256-bit one-time URL token, a hidden CSRF token, and a 6-digit TOTP code with replay-step tracking and `Sec-Fetch-Site: cross-site` rejection. The server closes the session after 5 failed attempts or after one verified submission.
   - The agent receives only `{ "event": "ready", "url": "...", "expires_at": "..." }` and `{ "event": "completed", "ok": true, "key": "...", "masked": "...", "verified_by": "totp" }`, never the secret value.
5. `kc-secret` calls Apple's `Security` framework under the `io.kc-secret.cli` service, which `KC_SECRET_SERVICE` overrides, with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` to prevent iCloud sync. Pass `--ttl <SECONDS>` to expire and delete a secret after a timeout, or `--once` to delete it after a single read.

## Requirements

- macOS 14+
- Swift 6.0+ toolchain

## Build and install

```sh
swift test
swift build -c release
mkdir -p ~/.local/bin
ln -sf "$(pwd)/.build/release/kc-secret" ~/.local/bin/kc-secret
kc-secret --help
```

Add `~/.local/bin` to your `PATH`.

## Usage

### 1. Local owner input

```sh
# Native macOS secure dialog (NSSecureTextField), usable even when triggered from an agent
kc-secret request OPENAI_API_KEY --gui --reason "Run local integration tests"

# Ephemeral one-time secret with 5-minute TTL
kc-secret request DEPLOY_TOKEN --gui --ttl 300 --once --reason "Single release upload"

# Interactive no-echo terminal prompt
kc-secret set GEMINI_API_KEY

# Import from macOS clipboard and immediately clear it
kc-secret import-clipboard GEMINI_API_KEY --prefix AIza
```

### 2. Remote and mobile owner verification

Run the one-time setup in an interactive terminal on your Mac:

```sh
# Generates a 160-bit TOTP seed in isolated Keychain and prints the otpauth:// URI once
kc-secret auth init --label "my-mac"
kc-secret auth status
```

Add the printed `otpauth://` URI or Base32 key to Apple Passwords, 1Password, or your authenticator app on iPhone.

Start a remote request from a mobile device or another machine:

```sh
# Option A: Via Cloudflare Quick Tunnel (temporary HTTPS tunnel, auto-terminated on completion)
kc-secret remote-request API_TOKEN --tunnel cloudflared --once --ttl 600 --reason "Approve remote deploy" --json

# Option B: Via Tailscale Serve / reverse proxy (HTTPS-only enforced for external hosts)
# (On Mac: tailscale serve --https=443 http://127.0.0.1:8787)
kc-secret remote-request API_TOKEN --port 8787 --public-url https://my-mac.example.ts.net --once --json

# Option C: Loopback-only (for SSH port forwarding: ssh -L 8787:127.0.0.1:8787 host)
kc-secret remote-request API_TOKEN --port 8787 --once --json
```

Open the one-time HTTPS link on your iPhone, enter your 6-digit TOTP code and the secret, and tap "Verify & Save to Mac Keychain". The server closes the link after saving.

### 3. Secret delivery

The `run` command filters child process standard output and standard error in real time and replaces secret values with `[REDACTED]`.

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

### 4. Inspect, list, and delete

```sh
kc-secret status MY_API_KEY
kc-secret list
kc-secret delete MY_API_KEY
```

- `list` omits `kSecReturnData`, so listing keys and policies such as `[once]` and `[expires=...]` never reads secret payloads.
- Key and environment variable names must match `^[A-Za-z_][A-Za-z0-9_]*$`. Invalid names exit with status `2`.

## License

MIT. See [LICENSE](LICENSE).

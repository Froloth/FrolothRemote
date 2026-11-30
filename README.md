# kc-secret

Standalone macOS Swift CLI tool for storing API keys in the macOS Keychain (from clipboard or stdin/TTY) and injecting them into child processes via `setenv` + `execvp` — without ever exposing raw secrets to stdout, stderr, logs, shell history, `ps` arguments, or `.env` files.

## Security Design

- Uses native Apple frameworks (`Security` and `AppKit`) directly — never shells out to `/usr/bin/security -w`, `pbpaste`, or `pbcopy`.
- Stores secrets as `kSecClassGenericPassword` items under service `dev.oozoofrog.kc-secret` with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
- Never accepts secrets as command-line arguments and never writes secrets to disk.
- Prints only masked previews (`***` for secrets of 10 characters or fewer, otherwise `<first4>...<last4>`).
- `list` queries Keychain attributes only (omitting `kSecReturnData`) so listing keys never touches secret payloads.
- `run` injects secrets into the child process environment with `setenv` and replaces the process via `execvp`, preserving native signals, TTY behavior, stdio, and exit codes.

## Requirements

- macOS 14+
- Swift 6.0+ toolchain

## Build & Install

```sh
swift test
swift build -c release
mkdir -p ~/.local/bin
install -m 755 .build/release/kc-secret ~/.local/bin/kc-secret
```

Ensure `~/.local/bin` is on your `PATH`.

## Usage

```sh
kc-secret --help
```

### Import from macOS clipboard

Reads the clipboard, trims surrounding whitespace/newlines, optionally checks a required prefix, stores the secret in Keychain, and clears the clipboard immediately (unless `--keep-clipboard` is passed):

```sh
kc-secret import-clipboard GEMINI_API_KEY --prefix AIza
# Saved GEMINI_API_KEY to macOS Keychain (AIza...tNsg, 39 bytes). Clipboard cleared.

kc-secret import-clipboard OPENAI_API_KEY --keep-clipboard
```

### Store from interactive prompt or stdin

Uses `readpassphrase` (no echo) when stdin is a TTY, or reads from stdin (trimming trailing CR/LF) when piped or when `--stdin` is passed:

```sh
# Interactive no-echo prompt
kc-secret set ANTHROPIC_API_KEY

# From stdin
printf '%s\n' "$SECRET" | kc-secret set ANTHROPIC_API_KEY --stdin
```

### Run a command with injected environment variables

Loads all specified keys from Keychain (failing cleanly with exit code `1` before `exec` if any key is missing) and replaces the process with `<COMMAND>`:

```sh
kc-secret run -k GEMINI_API_KEY -- your-cli --flag
kc-secret run --key OPENAI_API_KEY --key ANTHROPIC_API_KEY -- python3 app.py
kc-secret run --keys GEMINI_API_KEY,OPENAI_API_KEY -- npm test
```

### Inspect, list, and delete keys

```sh
kc-secret status GEMINI_API_KEY
kc-secret list
kc-secret delete GEMINI_API_KEY
```

### Key Name Validation

Key names must match `^[A-Za-z_][A-Za-z0-9_]*$`. Invalid key names exit with status code `2`.

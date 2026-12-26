# Messenger CLI (`src/cli/`)

The native Rust CLI binary (`messenger`) provides both scriptable one-shot commands (`--json`) and an interactive terminal chat/watch experience over HTTPS/WSS.

## Install

```bash
cargo install --path . --bin messenger
```

## Authentication & Profiles

Sessions are stored per named profile in owner-only `0600` files under `~/.config/messenger/profiles/` (atomic writes, symlink/permission checks on load).

Passwords are **never** accepted as CLI arguments (rejected to prevent exposure via `ps`/shell history). Supply passwords via:
- Interactive hidden terminal prompt (default; disables echo via `stty` and restores it cleanly on exit or Ctrl-C/`SIGTERM`)
- `--password-stdin`
- `--password-file <path>`
- `MESSENGER_PASSWORD` environment variable

```bash
messenger --server https://127.0.0.1:8080 --ca-cert ./ca.pem --profile alice register alice
messenger --server https://127.0.0.1:8080 --ca-cert ./ca.pem --profile alice login alice
messenger --profile alice logout
```

### TLS Pinning & Cleartext Warnings

- Passing `--ca-cert <path>` (or `MESSENGER_CA_CERT`) strictly pins **both HTTPS and WSS** trust roots to that CA (disabling ambient OS root CAs).
- Connecting over plaintext `http://` to any non-loopback host prints an explicit warning before prompting for credentials.

## Messaging, Lossless Images & Live Chat

```bash
# Send text or a byte-exact raster image (PNG, JPEG, GIF, WebP up to 10 MiB)
messenger --profile alice send @bob "Hey from the terminal!"
messenger --profile alice send @bob --image ./photo.png "Optional caption"

# Download an image attachment with automatic SHA-256 verification
messenger --profile bob download <attachment-id> -o ./saved.png

# Inspect directory, conversations (1-1 DMs and [group] entries), and paginated history
messenger --profile alice users
messenger --profile alice conversations
messenger --profile alice history @bob --limit 50

# Interactive 1-1 chat and live event stream (supports multi-surface sync & read cursors)
messenger --profile alice chat @bob
messenger --profile alice watch
```

## Group Chats

Manage groups with `messenger group <subcommand>` and target groups in `send`, `history`, `read`, or `chat` via `--group <id-or-name>` (resolves by UUID or exact/case-insensitive name; ambiguous names fail listing matching IDs):

```bash
# Create, inspect, and manage group membership
messenger --profile alice group create "Design" @bob @carol
messenger --profile alice group list
messenger --profile alice group members "Design"
messenger --profile alice group add "Design" @dave
messenger --profile alice group remove "Design" @dave
messenger --profile alice group rename "Design" "Product Design"
messenger --profile alice group leave "Product Design"

# Send text or lossless images to a group, view @sender-attributed history, or join live REPL
messenger --profile alice send --group "Design" "Kickoff at 2pm"
messenger --profile alice send --group "Design" --image ./spec.png "Updated mock"
messenger --profile bob history --group "Design" --limit 50
messenger --profile bob chat --group "Design"
```

In `chat --group`, live group messages display `@sender` attribution, rename/membership updates print inline notices, and removal exits cleanly. `watch` renders incoming group messages as `[group-name] @sender: ...` alongside `ConversationUpdated` and `ConversationRemoved` notices.

All remote text (group names, usernames, message bodies, and filenames) is sanitized before printing (stripping ANSI CSI/OSC/DCS escape sequences, C0/C1 controls, and Unicode BiDi overrides).

## Storage Parity & Admin Commands

Admin endpoints require `ADMIN_TOKEN` (supplied via `ADMIN_TOKEN`, `--admin-token-file`, or `--admin-token-stdin` — never as a positional argument):

```bash
messenger --profile alice health
ADMIN_TOKEN="..." messenger --server http://127.0.0.1:8080 admin validation
ADMIN_TOKEN="..." messenger --server http://127.0.0.1:8080 admin audit
```

Add `--json` to any command for machine-readable output (sensitive bearer tokens are omitted from `register`/`login` JSON output).

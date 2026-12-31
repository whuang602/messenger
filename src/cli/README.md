# Messenger CLI (`src/cli/`)

The native Rust CLI binary (`messenger`) provides both scriptable one-shot commands (`--json`) and an interactive terminal chat/watch experience over HTTPS/WSS.

## Install

Running `./scripts/bootstrap.sh` installs a managed `messenger` wrapper at `~/.local/bin/messenger` (and adds `~/.local/bin` to your shell `PATH`) automatically — container-aware on SteamOS/Distrobox. To install manually via Cargo instead:

```bash
cargo install --path . --bin messenger --locked
```

## Authentication, Profiles & Global Options

Sessions are stored per named profile in owner-only `0600` files under `~/.config/messenger/sessions/` (override directory with `--config-dir` / `MESSENGER_CONFIG_DIR`, server URL with `--server` / `MESSENGER_SERVER_URL`, profile with `--profile` / `MESSENGER_PROFILE`; atomic writes with symlink/permission checks on load).

Passwords and registration invite codes are **never** accepted as CLI arguments (rejected to prevent exposure via `ps`/shell history). Supply passwords via:
- Interactive hidden terminal prompt (default; disables echo via `stty` and restores it cleanly on exit or Ctrl-C/`SIGTERM`)
- `--password-stdin`
- `--password-file <path>`
- `MESSENGER_PASSWORD` environment variable

For `messenger register` against an invite-only server (`registration_mode: "invite_only"`), supply the invite code via:
- `MESSENGER_INVITE_CODE` environment variable (trimmed and zeroized after use)
- `--invite-code-file <path>` (regular file only, trimmed and zeroized after use)
- Automatic hidden interactive prompt when neither is set and `GET /health` reports `registration_mode == "invite_only"`

```bash
messenger --server https://127.0.0.1:8080 --ca-cert ./ca.pem --profile alice register alice
MESSENGER_INVITE_CODE="..." messenger --server https://127.0.0.1:8080 --profile alice register alice
messenger --server https://127.0.0.1:8080 --profile bob register bob --invite-code-file ~/.config/messenger/invite.txt
messenger --server https://127.0.0.1:8080 --ca-cert ./ca.pem --profile alice login alice
messenger --profile alice whoami
messenger --profile alice logout
messenger --profile alice logout --all --keep-current
messenger --profile alice logout --all
messenger --profile alice sessions
messenger --profile alice sessions revoke <session-id>
messenger --profile alice change-password
messenger --profile alice change-password --logout-all
```

### Session Management & Password Changes

- `messenger sessions` lists all active sessions (`ID`, `CURRENT`, `LAST SEEN`, `CREATED`, `EXPIRES`, `CLIENT`) without exposing raw tokens or token hashes; `messenger sessions revoke <session-id>` revokes a single session (and removes the local profile file if you revoke the current session).
- `messenger logout --all` revokes every active session and removes the local profile; add `--keep-current` to revoke all other devices while keeping the current CLI profile active.
- `messenger change-password` reads the current and new passwords securely via hidden terminal prompt, `MESSENGER_CURRENT_PASSWORD` / `MESSENGER_NEW_PASSWORD`, `--password-stdin` (current password on line 1, new password on line 2), or `--current-password-file` / `--new-password-file`. By default it rotates the current session token and atomically updates the `0600` local profile file; pass `--logout-all` to revoke every session and remove the local profile.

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

# Inspect directory, conversations (`chats` or alias `conversations`), paginated history, and read cursors
messenger --profile alice users
messenger --profile alice chats
messenger --profile alice history @bob --limit 50 --before-seq 100
messenger --profile alice read @bob

# Interactive 1-1 chat and live event stream (supports multi-surface sync & read cursors)
messenger --profile alice chat @bob
messenger --profile alice watch
```

## Group Chats

Manage groups with `messenger group <subcommand>` and target groups in `send`, `history`, `read`, or `chat` via `--group <id-or-name>` (resolves by UUID or exact/case-insensitive name; ambiguous names fail listing matching IDs). By default, newly added members only see messages sent after they join (`share_history_with_new_members: false`); pass `--share-history` on create or toggle it later with `group history-visibility <group> <on|off>`. Both `group list` and `group members` display the group's current history-visibility setting (and `--json` includes `share_history_with_new_members`):

```bash
# Create, inspect, and manage group membership & pre-join history visibility
messenger --profile alice group create "Design" @bob @carol
messenger --profile alice group create --share-history "Open Archive" @bob @carol
messenger --profile alice group list
messenger --profile alice group members "Design"
messenger --profile alice group history-visibility "Design" on
messenger --profile alice group history-visibility "Design" off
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
ADMIN_TOKEN="..." messenger --server http://127.0.0.1:8080 admin revoke-sessions @bob
```

Add `--json` to any command for machine-readable output (sensitive bearer tokens are omitted from `register`/`login`/`change-password` JSON output).

use super::{DEFAULT_PROFILE, DEFAULT_SERVER_URL};

pub fn help_text(topic: Option<&str>) -> String {
    match topic {
        Some("register") | Some("login") => "\
Usage: messenger register [OPTIONS] <username>
       messenger login [OPTIONS] <username>

Authenticate with a username and password (Argon2id-verified on the server).
Passwords and invite codes are never accepted as CLI arguments. By default,
reads MESSENGER_PASSWORD if set, or prompts interactively with hidden input.

For `register` on invite-only servers, supply the invite code via
MESSENGER_INVITE_CODE, --invite-code-file <PATH>, or the hidden interactive
prompt (automatically shown when /health reports registration_mode=invite_only).

Options:
      --password-stdin           Read password from standard input
      --password-file <PATH>     Read password from a regular file
      --invite-code-file <PATH>  Read registration invite code from a regular file (`register` only)

Examples:
  messenger register alice
  MESSENGER_INVITE_CODE=... messenger register alice
  messenger register alice --invite-code-file ~/.config/messenger/invite.txt
  messenger login alice --password-stdin < ~/.config/messenger/alice.pw
  messenger login alice --password-file ~/.config/messenger/alice.pw
"
        .to_string(),
        Some("group") => "\
Usage: messenger group <SUBCOMMAND> [ARGS]

Create and manage group conversations (up to 64 members). By default, newly
added members only see messages sent after they join; pass --share-history
on create or toggle it later with `history-visibility`.

Subcommands:
  create [--share-history] <name> <@u1> [@u2 ...]
                                      Create a new group with the given members
  list                                List your group conversations (alias: ls)
  members <group>                     List members and history visibility of a group
  add <group> <@username>             Add a member to a group (owner only)
  remove <group> <@username>          Remove a member from a group (owner only; alias: rm)
  rename <group> <new-name>           Rename a group (owner only)
  history-visibility <group> <on|off> Toggle pre-join history visibility for future joiners (owner only)
  leave <group>                       Leave a group (transfers ownership if you are the owner)

<group> accepts a group UUID or an exact/case-insensitive group name.

Examples:
  messenger group create \"Design\" @bob @carol
  messenger group create --share-history \"Design\" @bob @carol
  messenger group list
  messenger group members \"Design\"
  messenger group add \"Design\" @dave
  messenger group history-visibility \"Design\" on
  messenger group rename \"Design\" \"Product Design\"
  messenger group leave \"Product Design\"
"
        .to_string(),
        Some("send") => "\
Usage: messenger send [OPTIONS] <@username|user-id|conversation-id> [message...]
       messenger send --group <group> [OPTIONS] [message...]

Send a 1-1 direct message or group message, optionally attaching a lossless
image (PNG, JPEG, GIF, or WebP up to 10 MiB).

Without --image, omitting [message...] or passing `-` reads the message from
standard input. With --image, omitting [message...] sends the image without a
caption (pass `-` to read a caption from standard input).

Options:
  -g, --group <GROUP>   Send to a group conversation (by UUID or group name)
  -i, --image <PATH>    Attach an image file (verified byte-for-byte via SHA-256)

Examples:
  messenger send @bob \"Hello from the terminal!\"
  echo \"Piped note\" | messenger send @bob -
  messenger send @bob --image ./photo.png
  messenger send --group \"Design\" \"Kickoff at 2pm\"
  messenger send --group \"Design\" -i ./diagram.webp \"Architecture draft\"
"
        .to_string(),
        Some("download") | Some("dl") => "\
Usage: messenger download [OPTIONS] <attachment-id> <output-path>
       messenger download [OPTIONS] <attachment-id> -o <output-path>

Download an image attachment losslessly byte-for-byte, verify the X-Content-SHA256
response header against the received bytes, and save it to <output-path>.

Examples:
  messenger download 0195... ./saved.png
  messenger download 0195... -o ./saved.png
"
        .to_string(),
        Some("history") | Some("messages") | Some("log") => "\
Usage: messenger history [OPTIONS] <@username|conversation-id>
       messenger history --group <group> [OPTIONS]

Show message history for a direct or group conversation (ascending sequence
order) and advance your server-side read cursor to the newest displayed message.

Options:
  -g, --group <GROUP>   Show history for a group (by UUID or group name)
  -n, --limit <N>       Maximum messages to fetch (default: 50, max: 200)
      --before-seq <N>  Fetch messages with seq < N (alias: --before)
      --after-seq <N>   Fetch messages with seq > N (alias: --after)
"
        .to_string(),
        Some("read") => "\
Usage: messenger read [OPTIONS] <@username|conversation-id>
       messenger read --group <group> [OPTIONS]

Mark a conversation read up to --seq <N> (defaults to the conversation's latest
message) and synchronize unread state across all your connected surfaces.

Options:
  -g, --group <GROUP>   Target a group conversation (by UUID or group name)
      --seq <N>         Mark read through sequence number N
"
        .to_string(),
        Some("chat") => "\
Usage: messenger chat [OPTIONS] <@username|conversation-id>
       messenger chat --group <group> [OPTIONS]

Start an interactive real-time 1-1 or group terminal chat over WebSocket.

Options:
  -g, --group <GROUP>   Join a group conversation (by UUID or group name)
  -n, --history <N>     Recent messages to load on join (default: 20, 0 to skip)

In-chat slash commands:
  /history [N]          Load N older messages before the oldest shown
  /sync                 Fetch any new messages via HTTP
  /ping                 Send a WebSocket ping
  /help                 Show in-chat commands
  /quit, /exit          Leave the chat cleanly
"
        .to_string(),
        Some("logout") => "\
Usage: messenger logout [OPTIONS]

Revoke your active session(s) on the server.

Without flags, revokes only the current session and removes the local profile.
With --all, revokes all active sessions for your account; add --keep-current
to revoke every other session while keeping the current CLI profile signed in.

Options:
      --all             Revoke all active sessions for your account
      --keep-current    Keep the current session active (requires --all)

Examples:
  messenger logout
  messenger logout --all
  messenger logout --all --keep-current
"
        .to_string(),
        Some("sessions") | Some("session") => "\
Usage: messenger sessions
       messenger sessions list
       messenger sessions revoke <session_id>

Inspect active sessions for your account or revoke a specific session by ID.
Revoking your own current session also removes the local profile file.

Subcommands:
  list                  List active sessions (default; alias: ls)
  revoke <session_id>   Revoke a specific session UUID (alias: rm)

Examples:
  messenger sessions
  messenger --json sessions
  messenger sessions revoke 0195...
"
        .to_string(),
        Some("change-password") => "\
Usage: messenger change-password [OPTIONS]

Change your account password (Argon2id-verified on the server). Passwords are
never accepted as CLI arguments.

By default, rotates the current session token (atomically updating the 0600
local profile file) and revokes all other active sessions. Pass --logout-all
to revoke every session including the current one and remove the local profile.

Supply passwords interactively (hidden terminal prompt), via environment
variables (MESSENGER_CURRENT_PASSWORD / MESSENGER_NEW_PASSWORD), via
--password-stdin (line 1: current password, line 2: new password), or via
--current-password-file / --new-password-file <PATH>.

Options:
      --logout-all                    Revoke all sessions including current
      --password-stdin                Read current (line 1) and new (line 2) passwords from stdin
      --current-password-file <PATH>  Read current password from a regular file
      --new-password-file <PATH>      Read new password from a regular file

Examples:
  messenger change-password
  messenger change-password --logout-all
  printf '%s\\n%s\\n' \"$OLD\" \"$NEW\" | messenger change-password --password-stdin
"
        .to_string(),
        Some("admin") => "\
Usage: messenger [--server <URL>] admin <validation|audit> [--admin-token-stdin | --admin-token-file <PATH>]
       messenger [--server <URL>] admin revoke-sessions <user_id|@username> [--admin-token-stdin | --admin-token-file <PATH>]

Run administrative operations requiring ADMIN_TOKEN (from the environment by
default). Never falls back to user profile URLs; pass --server or
MESSENGER_SERVER_URL to target a non-default server.

Subcommands:
  validation                         Show live write/read parity stats and latencies
  audit                              Run a full 1-to-1 scan (exits with code 2 on drift)
  revoke-sessions <id|@username>     Revoke all sessions & disconnect WebSockets for a user

Options:
      --admin-token-stdin        Read ADMIN_TOKEN from standard input
      --admin-token-file <PATH>  Read ADMIN_TOKEN from a file
"
        .to_string(),
        _ => format!(
            "\
messenger — Rust CLI client for messenger-server

Usage:
  messenger [GLOBAL OPTIONS] <COMMAND> [ARGS]

Global Options:
  -s, --server <URL>      Server base URL (env: MESSENGER_SERVER_URL, default: {DEFAULT_SERVER_URL})
  -p, --profile <NAME>    Session profile name (env: MESSENGER_PROFILE, default: {DEFAULT_PROFILE})
      --config-dir <DIR>  Session config directory (env: MESSENGER_CONFIG_DIR)
      --ca-cert <PATH>    PEM CA bundle for self-signed/private TLS servers (env: MESSENGER_CA_CERT)
      --json              Emit machine-readable JSON output
  -h, --help              Print help
  -V, --version           Print version

Commands:
  health                        Check server /health status
  register <username>           Create a new password-protected account and save session
  login <username>              Sign in with username & password and save session
  logout [--all]                Revoke current or all sessions (with optional --keep-current)
  change-password               Change account password and rotate or revoke sessions
  sessions [revoke <id>]        List active sessions or revoke a specific session
  whoami                        Show the authenticated user and active profile
  users                         List registered users
  chats                         List your conversations (1-1 & groups) with unread counts
  group <subcommand>            Create and manage group conversations
  send <target> [msg...]        Send a 1-1 or --group message (supports -i/--image or stdin)
  download <att-id> <out-path>  Download and SHA-256-verify an image attachment
  history <target>              Show 1-1 or --group history (aliases: messages, log)
  read <target>                 Mark a 1-1 or --group conversation read across surfaces
  chat <target>                 Open an interactive live 1-1 or --group WebSocket chat
  watch                         Stream all live WebSocket events (NDJSON with --json)
  admin <subcommand>            Run `validation`, `audit`, or `revoke-sessions <target>`

Examples:
  messenger register alice
  messenger --profile bob register bob --password-stdin
  messenger sessions
  messenger logout --all --keep-current
  messenger change-password
  messenger send @bob \"Hey Bob!\"
  messenger group create \"Design\" @bob @carol
  messenger send --group \"Design\" --image ./photo.png \"Check this out\"
  messenger --profile bob chat --group \"Design\"
  ADMIN_TOKEN=... messenger admin audit
  ADMIN_TOKEN=... messenger admin revoke-sessions @bob
"
        ),
    }
}

# messenger-server

Core Rust chat server (Milestone 1: 1-1 real-time messaging) with **1-to-1 mirrored storage** across PostgreSQL and [`whuang602/database`](https://github.com/whuang602/database) (`db-engine`) for data backup and live parity validation.

## Architecture

- **HTTP + WebSocket Server (`axum` + `tokio`)**:
  - Real-time 1-1 message delivery over WebSockets (`/ws`) via an in-memory `ConnectionHub` supporting multiple concurrent sessions (tabs) per user. Each connection has a bounded outbound queue; a consumer that cannot keep up is evicted instead of growing memory without bound.
  - Connection-scoped frames (`pong`, `message_ack`, `error`) go **only** to the connection that triggered them; `message`, and `delivered` receipts are fanned out to every connection of the target user.
  - Offline queueing backed by persistent storage: messages sent while a recipient is offline are stored with `delivered_at = NULL`, pushed automatically when the recipient connects, and trigger `delivered` receipts back to the sender.
  - Logging out (`POST /api/v1/auth/logout`) immediately closes every WebSocket opened with the revoked token.
  - Future-ready data model: conversations use a `kind` (`direct` / `group`) + `conversation_members` model, and messages carry `content_type` (`text/plain` now, ready for E2EE ciphertext payloads later).
- **Mirrored Storage (`src/storage/mirrored.rs`)**:
  - **PostgreSQL** (`src/storage/postgres.rs`) is the authoritative source of truth.
  - Writes are mirrored 1-for-1 into **`db-engine`** (`src/storage/custom_db.rs`), imported directly from `https://github.com/whuang602/database.git` (kept completely outside this repository). The engine is owned by a single dedicated worker thread fed by a bounded FIFO queue, and its file is protected by an exclusive advisory lock (a second server on the same `CUSTOM_DB_PATH` fails fast at startup) and created with `0600` permissions on Unix.
  - Reads are (by default) also issued to `db-engine`, compared for exact equality, and any `write_error`, `read_error`, or `read_mismatch` is logged and recorded in telemetry **without failing chat requests**.
  - Telemetry and audit output are redacted: session tokens are truncated and message bodies are replaced by `<redacted:N bytes>`.

## Keeping `whuang602/database` External

`db-engine` is referenced as an external Cargo git dependency in `Cargo.toml` — no database source code lives in this repository:

```toml
db-engine = { git = "https://github.com/whuang602/database.git", branch = "main" }
```

- **Pull latest upstream `database` commits:**
  ```bash
  cargo update -p db-engine
  ```
- **Develop against a local checkout of `database` simultaneously** (without modifying `Cargo.toml`): create a local `.cargo/config.toml` (or pass `--config`):
  ```toml
  [patch."https://github.com/whuang602/database.git"]
  db-engine = { path = "../database/crates/engine" }
  ```

## Quick Start

1. Start PostgreSQL:
   ```bash
   docker compose up -d
   ```

2. Run the server:
   ```bash
   export DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger"
   export CUSTOM_DB_PATH="./messenger_custom.db"
   export MESSENGER_BIND_ADDR="0.0.0.0:8080"
   export ADMIN_TOKEN="$(openssl rand -hex 32)"   # enables /api/v1/storage/*
   cargo run
   ```

   The server shuts down gracefully on `SIGINT`/`SIGTERM`: it drains the `db-engine` write queue, releases the custom DB file lock, and closes the Postgres pool.

## Configuration

All configuration is read from environment variables. Invalid values fail fast at startup.

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://messenger:messenger_dev_password@localhost:5432/messenger` | PostgreSQL connection string (the source of truth). Migrations are applied on startup. |
| `CUSTOM_DB_PATH` | `./messenger_custom.db` | File used by the mirrored `db-engine` store. Created with `0600` permissions (Unix) and exclusively locked; only one server process may use a given path. |
| `MESSENGER_BIND_ADDR` | `0.0.0.0:8080` | Socket address for the HTTP + WebSocket listener. Takes precedence over `PORT`. |
| `PORT` | `8080` | Fallback listen port (`0.0.0.0:$PORT`) used when `MESSENGER_BIND_ADDR` is unset. |
| `STATIC_DIR` | *(unset)* | Optional path to a built web frontend (e.g. `./web/dist`). When set, serves the SPA and API from one origin while keeping unknown `/api/*` routes returning JSON `404`. |
| `MIRROR_BACKFILL_ON_START` | `true` | When `true` and `db-engine` starts empty (e.g. after recreating or upgrading the `.db` file), replays existing PostgreSQL rows into `db-engine` before serving traffic. |
| `ADMIN_TOKEN` | *(unset)* | Bearer token required by `/api/v1/storage/*`. **When unset (or blank) those endpoints are disabled and return `503`.** Surrounding whitespace is trimmed. |
| `ALLOWED_ORIGINS` | *(unset)* | Comma-separated CORS origin allowlist (e.g. `https://chat.example.com,http://localhost:5173`). When unset, any origin is allowed (local development only — set this in production). Only `GET`, `POST`, `OPTIONS` and the `Authorization`/`Content-Type` headers are permitted. |
| `MIRROR_MODE` | `sync` | How PostgreSQL traffic is mirrored into `db-engine`: `sync` (writes wait for the mirror write, reads are verified), `async` (writes are queued without waiting, reads verified), `write_only` (writes mirrored, reads not verified), `disabled` (`db-engine` never touched; the audit endpoint returns `400`). |
| `PG_MAX_CONNECTIONS` | `16` | Maximum PostgreSQL pool size (must be `>= 1`). |
| `MAX_DISCREPANCY_LOG` | `200` | Maximum number of recent discrepancy events kept in memory for `/api/v1/storage/validation`. |
| `TEST_DATABASE_URL` | *(unset)* | **Tests only.** Preferred over `DATABASE_URL` by `integration_tests`. The role needs the `CREATEDB` privilege (or superuser). |

## REST API

Errors always use the same JSON envelope:

```json
{ "error": { "code": "bad_request", "message": "human readable explanation" } }
```

| Status | `code` | Meaning |
| --- | --- | --- |
| `400` | `bad_request` | Validation failure (malformed input, NUL byte, oversized body, negative cursor, `limit=0`, ...) |
| `401` | `unauthorized` | Missing/invalid/revoked bearer token, or wrong admin token |
| `403` | `forbidden` | Authenticated, but not a member of the conversation |
| `404` | `not_found` | Unknown user, conversation or recipient |
| `409` | `conflict` | Username already taken |
| `503` | `service_unavailable` | Storage admin endpoints disabled (`ADMIN_TOKEN` unset) |
| `500` | `internal_error` | Unexpected server/storage failure (details are logged server-side only) |

| Method & Path | Auth | Description |
| --- | --- | --- |
| `GET /health` | No | `{ status, postgres, custom_db_file_bytes, online_users }`; returns `503` with `status: "degraded"` when Postgres is unreachable. The custom DB path is intentionally **not** exposed. |
| `POST /api/v1/users/register` | No | Register `{ "username": "alice" }` → `201 { user, token }`. Usernames are 2–32 ASCII characters (`a-z`, `0-9`, `_`, `-`, `.`), trimmed and lowercased; non-ASCII look-alikes (e.g. the Kelvin sign `U+212A`) are rejected. |
| `POST /api/v1/auth/login` | No | Issue a new bearer token for an existing `{ "username": "alice" }` (case-insensitive) → `200 { user, token }` |
| `POST /api/v1/auth/logout` | Bearer | Revoke the current bearer token (deletes the session in both DBs and closes its WebSockets) → `204` |
| `GET /api/v1/users/me` | Bearer | Current authenticated user |
| `GET /api/v1/users` | Bearer | List registered users |
| `GET /api/v1/conversations` | Bearer | List the user's conversations enriched with `last_read_seq`, `unread_count` (excluding own messages), and `last_message`, ordered by newest activity |
| `POST /api/v1/conversations/direct` | Bearer | Get/create the 1-1 conversation with `peer_user_id` or `peer_username` (if both are given they must refer to the same user). Safe to call concurrently from both sides. |
| `GET /api/v1/conversations/{id}/messages` | Bearer | Paginated history, see below |
| `POST /api/v1/conversations/{id}/read` | Bearer | Advance the caller's read cursor `{ "seq": N }` (monotonic, clamped to `last_seq`); broadcasts `read_updated` to the caller's own connected sessions only |
| `POST /api/v1/messages` | Bearer | Send a 1-1 message → `201 Message`, see below |
| `GET /api/v1/storage/validation` | Admin bearer | Live Postgres vs `db-engine` parity counters, latencies, queue depth, mirror mode, recent (redacted) discrepancies |
| `POST /api/v1/storage/audit` | Admin bearer | Full 1-to-1 scan of every row, read cursor, and secondary index; only one audit runs at a time (a concurrent call gets `400`) |

Bearer authentication uses `Authorization: Bearer <token>`; the `Bearer` scheme is matched case-insensitively (`bearer`, `BEARER`, ...) and the token must not contain whitespace.

### Admin endpoints

`/api/v1/storage/*` require `Authorization: Bearer <ADMIN_TOKEN>` (a user session token is **not** accepted):

| Situation | Response |
| --- | --- |
| `ADMIN_TOKEN` not configured | `503 service_unavailable` |
| Header missing, wrong scheme, or wrong token | `401 unauthorized` |
| Correct admin token | `200` |

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" http://localhost:8080/api/v1/storage/validation
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" http://localhost:8080/api/v1/storage/audit
```

### Sending messages

`POST /api/v1/messages` body:

| Field | Required | Notes |
| --- | --- | --- |
| `recipient_id` **or** `conversation_id` | one of them | Sending to yourself is rejected. If both are given they must match. |
| `body` | yes | Non-blank, must not contain NUL (`\0`), at most **16 KiB** (16384 bytes) |
| `content_type` | no | Defaults to `text/plain`; printable ASCII, at most 64 characters |
| `client_msg_id` | no | Opaque client correlation ID (≤ 128 bytes, no control characters); echoed in WebSocket `message_ack` / `error` frames |

### Message history

`GET /api/v1/conversations/{id}/messages` returns `{ "messages": [...], "has_more": bool }`, always ordered by ascending `seq`.

- `after_seq=N` (default `0`): messages with `seq > N`, oldest first.
- `before_seq=N`: the **newest** page of messages with `seq < N` (walk backwards through history). `after_seq` and `before_seq` are mutually exclusive.
- `limit`: default **50**, maximum **200** (larger values are clamped), minimum `1`.
- `has_more` is `true` when more messages exist beyond the returned page in the direction of travel.
- Negative cursors, `limit=0` and non-numeric values return `400`.

## WebSocket Protocol (`GET /ws?token=<token>`)

Also accepts `Authorization: Bearer <token>`. An invalid, missing or revoked token fails the handshake with `401`. Incoming frames are limited to 32 KiB, the server sends a ping every 30 s and drops connections that stay silent for 90 s.

**Client → Server:**
- `{"type": "send_message", "client_msg_id": "opt-id", "recipient_id": "<uuid>", "body": "Hi!"}` (or `"conversation_id"`; optional `"content_type"`)
- `{"type": "mark_read", "conversation_id": "<uuid>", "seq": 12}`
- `{"type": "ping"}`

**Server → Client:**
- `{"type": "connected", "user": {...}}`
- `{"type": "message", "message": {...}}` — to every connection of the recipient, and to the sender's other connected surfaces (excluding the originating WS connection, which receives `message_ack`)
- `{"type": "message_ack", "client_msg_id": "opt-id", "message": {...}}` — only to the sending connection
- `{"type": "delivered", "message_id": "<uuid>", "conversation_id": "<uuid>", "delivered_at": "..."}` — to every connection of the sender
- `{"type": "read_updated", "conversation_id": "<uuid>", "user_id": "<uuid>", "last_read_seq": 12}` — only to the reader's own connected sessions (syncs unread counts across surfaces without leaking read state to peers)
- `{"type": "pong"}` — only to the pinging connection
- `{"type": "error", "client_msg_id": "opt-id", "code": "...", "message": "..."}` — only to the originating connection. `client_msg_id` is present when the failed frame carried one. `code` is one of the REST error codes above, or `invalid_frame`, `rate_limited`, `connection_closing`.

## CLI Client (`messenger`)

This repository also ships a native Rust CLI client (`messenger`) that talks to the same REST and WebSocket API (`Authorization: Bearer` header on `/ws`, no `?token=` query string) and stores session tokens with `0600` permissions in `$XDG_CONFIG_HOME/messenger/sessions/<profile>.json` (or `~/.config/messenger/sessions/<profile>.json`).

```bash
# Run directly with Cargo
cargo run --bin messenger -- --help

# Or install `messenger` into ~/.cargo/bin
cargo install --path . --bin messenger
```

### Quick Walkthrough

```bash
# 1. Check server health
messenger --server http://127.0.0.1:8080 health

# 2. Register two local profiles (great for testing in two terminals)
messenger --server http://127.0.0.1:8080 --profile alice register alice
messenger --server http://127.0.0.1:8080 --profile bob register bob

# 3. Send a one-off message (or pipe from stdin with `-`)
messenger --profile alice send @bob "Hey Bob, from the terminal!"
echo "Piped note" | messenger --profile bob send @alice -

# 4. List users, conversations, and paginated history
messenger --profile alice users
messenger --profile alice chats
messenger --profile alice history @bob --limit 20

# 5. Interactive live 1-1 WebSocket chat (supports /history, /sync, /ping, /quit)
messenger --profile alice chat @bob

# 6. Stream all live WebSocket events (NDJSON with --json)
messenger --profile bob --json watch

# 7. Check PostgreSQL <-> db-engine parity (exits with code 2 if audit detects drift)
ADMIN_TOKEN="dev-admin-secret" messenger admin validation
ADMIN_TOKEN="dev-admin-secret" messenger admin audit

# 8. Sign out (revokes token on server and removes local session file)
messenger --profile alice logout
```

Global options (`--server` / `MESSENGER_SERVER_URL`, `--profile` / `MESSENGER_PROFILE`, `--config-dir` / `MESSENGER_CONFIG_DIR`, `--json`) work with every command. Saved session tokens are strictly bound to the server URL that issued them and are never sent to a different `--server`.

## Running Tests

- **Unit & `db-engine` standalone tests** (no Postgres required): file locking, permissions, `last_seq` / `delivered_at` semantics, pagination, CLI argument/session/URL helpers, and `ConnectionHub` behaviour:
  ```bash
  cargo test --lib
  cargo test --test custom_db_tests
  ```
- **Full suite including PostgreSQL + WebSocket + CLI + parity validation tests**:
  ```bash
  DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger" cargo test
  ```
  `integration_tests` and `cli_tests` **require** `TEST_DATABASE_URL` or `DATABASE_URL` and **fail (they do not skip)** when neither is set. The role must have the `CREATEDB` privilege (or be a superuser): every test creates an isolated `messenger_test_<uuid>` database and drops it with `DROP DATABASE ... WITH (FORCE)` when it finishes — also when an assertion fails. If a test process is killed outright (`SIGKILL`), leftover databases can be removed with:
  ```bash
  psql "$DATABASE_URL" -Atc "select datname from pg_database where datname like 'messenger_test_%'"
  ```
- **Lints** (warnings are errors in CI):
  ```bash
  cargo clippy --all-targets -- -D warnings
  ```

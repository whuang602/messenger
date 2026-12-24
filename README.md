# messenger-server

Core Rust chat server (Milestone 1: 1-1 real-time messaging) with **1-to-1 mirrored storage** across PostgreSQL and [`whuang602/database`](https://github.com/whuang602/database) (`db-engine`) for data backup and live parity validation.

## Architecture

- **HTTP + WebSocket Server (`axum` + `tokio`)**:
  - Real-time 1-1 message delivery over WebSockets (`/ws`) via an in-memory `ConnectionHub` supporting multiple concurrent sessions per user.
  - Offline queueing backed by persistent storage: messages sent while a recipient is offline are stored with `delivered_at = NULL`, pushed automatically when the recipient connects, and trigger `delivered` receipts back to the sender.
  - Future-ready data model: conversations use a `kind` (`direct` / `group`) + `conversation_members` model, and messages carry `content_type` (`text/plain` now, ready for E2EE ciphertext payloads later).
- **Mirrored Storage (`src/storage/mirrored.rs`)**:
  - **PostgreSQL** (`src/storage/postgres.rs`) is the authoritative source of truth.
  - Every write is synchronously mirrored 1-for-1 into **`db-engine`** (`src/storage/custom_db.rs`), imported directly from `https://github.com/whuang602/database.git` (kept completely outside this repository).
  - Every read queries both PostgreSQL and `db-engine`, compares results for exact equality, records latencies/file-size telemetry, and logs any `write_error`, `read_error`, or `read_mismatch` without failing chat requests.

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
   cargo run
   ```

## REST API

| Method & Path | Auth | Description |
| --- | --- | --- |
| `GET /health` | No | Server health, Postgres status, custom DB size, online user count |
| `POST /api/v1/users/register` | No | Register `{ "username": "alice" }` → `{ user, token }` |
| `POST /api/v1/auth/login` | No | Issue bearer token for existing `{ "username": "alice" }` |
| `POST /api/v1/auth/logout` | Bearer | Revoke current bearer token (tests `delete` in both DBs) |
| `GET /api/v1/users/me` | Bearer | Current authenticated user |
| `GET /api/v1/users` | Bearer | List registered users |
| `GET /api/v1/conversations` | Bearer | List user's conversations |
| `POST /api/v1/conversations/direct` | Bearer | Get/create 1-1 conversation (`peer_user_id` or `peer_username`) |
| `GET /api/v1/conversations/{id}/messages` | Bearer | Paginated history (`?after_seq=0&limit=50`) |
| `POST /api/v1/messages` | Bearer | Send a 1-1 message (`recipient_id` or `conversation_id`, `body`) |
| `GET /api/v1/storage/validation` | No | Live Postgres vs `db-engine` parity counters, latencies, discrepancies |
| `POST /api/v1/storage/audit` | No | Full 1-to-1 scan comparing every row in Postgres against `db-engine` |

## WebSocket Protocol (`GET /ws?token=<token>`)

Also accepts `Authorization: Bearer <token>`.

**Client → Server:**
- `{"type": "send_message", "client_msg_id": "opt-id", "recipient_id": "<uuid>", "body": "Hi!"}` (or `"conversation_id"`)
- `{"type": "ping"}`

**Server → Client:**
- `{"type": "connected", "user": {...}}`
- `{"type": "message", "message": {...}}`
- `{"type": "message_ack", "client_msg_id": "opt-id", "message": {...}}`
- `{"type": "delivered", "message_id": "<uuid>", "conversation_id": "<uuid>", "delivered_at": "..."}`
- `{"type": "pong"}`
- `{"type": "error", "code": "...", "message": "..."}`

## Running Tests

- **Unit & `db-engine` standalone tests** (no Postgres required):
  ```bash
  cargo test --test custom_db_tests
  ```
- **Full suite including PostgreSQL + WebSocket + parity validation tests**:
  ```bash
  DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger" cargo test
  ```

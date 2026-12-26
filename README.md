# Messenger

A fast, real-time **1-1 chat server** written in Rust (`axum` + `tokio`), paired with a responsive **React/TypeScript web app** and a native **Rust CLI (`messenger`)**.

Every write is stored in **PostgreSQL** (source of truth) and mirrored **1-for-1** into [`whuang602/database`](https://github.com/whuang602/database) (`db-engine`) for backup and continuous parity validation against our custom storage engine.

![Messenger System Architecture](docs/architecture.png)

## What's Inside

- **Core Server (`src/`)** — HTTP REST API, WebSocket `ConnectionHub` with multi-surface fan-out (sibling tabs/CLI sync, delivery receipts, private read cursors, offline backlog drain), lossless byte-for-byte image attachments (PNG/JPEG/GIF/WebP up to 10 MiB), and optional single-origin static SPA serving (`STATIC_DIR`).
- **Mirrored Storage (`src/storage/`)** — Writes PostgreSQL first, mirrors every user, session, conversation, message, read cursor, and raw binary image attachment into external `db-engine`, shadow-verifies reads with redacted drift telemetry, and supports repeatable-read startup backfill + full parity audits.
- **Web Client (`web/`)** — Desktop & mobile React/TypeScript SPA with live WebSocket delivery, inline image upload/paste/download, date dividers, grouped bubbles, per-thread drafts, conversation search, and a built-in DB Parity inspector.
- **Native CLI (`src/cli/`)** — Scriptable & interactive `messenger` binary supporting multi-profile `0600` sessions, `send -i/--image`, SHA-256-verified `download`, live `chat`/`watch`, `--json` output, and `admin` parity checks.

> `db-engine` stays external via Cargo git dependency (`whuang602/database`). Pull updates with `cargo update -p db-engine`, or override locally in `.cargo/config.toml` with `[patch."https://github.com/whuang602/database.git"]`.

## Quick Start

### One-Command Fresh-Machine Setup (Linux / macOS / Raspberry Pi)

[`scripts/bootstrap.sh`](scripts/bootstrap.sh) installs missing prerequisites (`git`, C compiler, Rust `>= 1.89`, Node.js `>= 22`), provisions PostgreSQL (Docker Compose by default, or native PostgreSQL fallback), builds `web/dist` and both Rust binaries, and can start the server immediately:

```bash
./scripts/bootstrap.sh --start                              # Docker Postgres (or native fallback) + web UI + server on :8080
./scripts/bootstrap.sh --pg=native --release --start        # Bare-metal Linux / Raspberry Pi optimized build
./scripts/bootstrap.sh --check                              # Check installed prerequisites without modifying anything
```

### Manual Setup

#### 1. Start PostgreSQL & the Server

```bash
docker compose up -d
export DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger"
export ADMIN_TOKEN="$(openssl rand -hex 32)"   # optional: enables /api/v1/storage/*
cargo run
```

The server listens on `0.0.0.0:8080` (`MESSENGER_BIND_ADDR` or `PORT`), applies SQL migrations automatically, and creates `./messenger_custom.db` (`CUSTOM_DB_PATH`).

#### 2. Run the Web App

```bash
cd web && npm ci && npm run dev
```

Or build once (`npm run build`) and serve directly from `messenger-server` via `STATIC_DIR=./web/dist`.

#### 3. Use the CLI

```bash
cargo install --path . --bin messenger

messenger --server http://127.0.0.1:8080 --profile alice register alice
messenger --server http://127.0.0.1:8080 --profile bob register bob
messenger --profile alice send @bob "Hey from the terminal!"
messenger --profile alice send @bob --image ./photo.png "Byte-exact PNG"
messenger --profile bob download <attachment-id> -o ./saved.png
messenger --profile alice chat @bob
```

## Key Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://messenger:...@localhost:5432/messenger` | Authoritative PostgreSQL database |
| `CUSTOM_DB_PATH` | `./messenger_custom.db` | Mirrored `db-engine` file (exclusively locked, `0600`) |
| `MESSENGER_BIND_ADDR` / `PORT` | `0.0.0.0:8080` | Server listen address / fallback port |
| `STATIC_DIR` | *(unset)* | Optional built `web/dist` directory to serve on one origin |
| `MIRROR_MODE` | `sync` | `sync`, `async`, `write_only`, or `disabled` |
| `ADMIN_TOKEN` | *(unset)* | Bearer token enabling `/api/v1/storage/*` parity & audit APIs |

## Testing

```bash
# Rust unit + standalone db-engine tests (no Postgres required)
cargo test --lib && cargo test --test custom_db_tests

# Full Rust suite (server, WebSocket, CLI, Postgres <-> db-engine parity)
DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger" cargo test
cargo clippy --all-targets -- -D warnings

# Web client tests, lint & build
cd web && npm test && npm run lint && npm run build
```

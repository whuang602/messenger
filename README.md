# Messenger

A fast, real-time **1-1 and group chat server** written in Rust (`axum` + `tokio`), paired with a responsive **React/TypeScript web app** and a native **Rust CLI (`messenger`)**.

Every write is persisted to **PostgreSQL** (source of truth) and mirrored **1-for-1** into [`whuang602/database`](https://github.com/whuang602/database) (`db-engine` v0.2, Format v2) for backup and continuous parity validation against our external custom database engine.

## Goal

Build a lean, security-first, **self-hostable private messenger** designed to run on a local Linux machine or Raspberry Pi (over LAN or Tailscale), while continuously stress-testing and validating our custom storage engine in real workloads. Current capabilities cover 1-1 and group chats (up to 64 members), lossless image transfer, multi-surface sync across web and CLI, native TLS, and AES-256-GCM encryption at rest; future milestones target Spaces/Channels and client-side end-to-end encryption.

## Architecture

![Messenger System Architecture](docs/architecture.png)

## Quick Start

### One-Command Setup (Linux / macOS / Raspberry Pi)

```bash
./scripts/bootstrap.sh --start                        # Installs deps, starts Postgres, builds web + Rust, runs on :8080
./scripts/bootstrap.sh --pg=native --release --start  # Bare-metal / Raspberry Pi release build
```

### Manual Setup

```bash
# 1. Start PostgreSQL (bound to loopback 127.0.0.1:5432:5432) and the server (applies migrations automatically)
docker compose up -d
export DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger"
cargo run

# 2. (Optional) Start the web dev server on http://127.0.0.1:5173
cd web && npm ci && npm run dev

# 3. (Optional) Install the native CLI
cargo install --path . --bin messenger
```

To serve the web app directly from `messenger-server` on a single origin, build `web/` (`npm run build`) and set `STATIC_DIR=./web/dist`.

## Component Guides

Nuanced configuration, security controls, CLI workflows, and testing instructions live in each component's directory:

- **[`src/README.md`](src/README.md)** — Core server, 1-1 & group REST/WebSocket APIs (including per-group `share_history_with_new_members`, default `false`), Argon2id auth & `(ip, username)` login rate limiting, `ALLOW_REGISTRATION` / `REGISTRATION_INVITE_CODE`, message/attachment rate limits & storage quotas, native TLS, AES-256-GCM at-rest encryption, mirrored storage (`db-engine`), environment variables, and CI/testing.
- **[`src/cli/README.md`](src/cli/README.md)** — Native `messenger` CLI usage, invite-code registration (`MESSENGER_INVITE_CODE` / `--invite-code-file`), `messenger group` / `--share-history` / `group history-visibility` workflows, `--ca-cert` TLS pinning, lossless `--image` send/download, profiles, and `admin` parity commands.
- **[`web/README.md`](web/README.md)** — React/TypeScript web client architecture, group creation modal & info drawer, single-use WS tickets, lossless images, mobile support, and npm security checks.
- **[`scripts/README.md`](scripts/README.md)** — Fresh-machine bootstrap script flags, Docker vs. native PostgreSQL modes, and Raspberry Pi setup.

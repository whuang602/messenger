# Messenger

**Private messaging you actually own.** A fast, real-time 1-1 and group chat server written in Rust (`axum` + `tokio`), paired with a responsive **Desktop & Mobile web app** and a native **Rust CLI (`messenger`)** — all synced live over one unified API.

![Messenger live demo across Desktop Web, Mobile Web, and Native Rust CLI](docs/surfaces-demo.gif)

### Three Surfaces. One Live Thread.

- **Desktop Web** — Clean floating canvas layout with a collapsible sidebar (`⌘\`), translucent floating chat header, Light/Dark mode, 7 customizable accent colors, lossless image sharing, session management, and a single Settings gear (`⚙`) keeping developer tools neatly out of the way.
- **Mobile Web** — Frameless, distraction-free experience tuned for thumbs, software keyboards, and narrow viewports — zero external fonts, zero trackers, installable straight to your home screen.
- **Native Rust CLI (`messenger`)** — Send text or byte-exact images (`--image`), manage groups and sessions, watch live streams, and audit storage right from your terminal.

Every write is persisted to **PostgreSQL** (source of truth) and mirrored **1-for-1** into [`whuang602/database`](https://github.com/whuang602/database) (`db-engine` v0.2, Format v2) for backup and continuous parity validation against our external custom database engine.

## Goal

Build a self-contained, security-first, **self-hostable private messenger** designed to run on a local Linux machine, Steam Deck, or Raspberry Pi (over LAN, WireGuard, or Tailscale), while continuously stress-testing and validating our custom storage engine in real workloads. Current capabilities cover 1-1 and group chats (up to 64 members), lossless image transfer, multi-surface sync across web and CLI, session management and password rotation, native TLS, and AES-256-GCM encryption at rest; future milestones target Spaces/Channels and client-side end-to-end encryption.

## Architecture

![Messenger System Architecture](docs/architecture.png)

## Quick Start

### One-Command Setup (Linux / macOS / Raspberry Pi / Steam Deck)

```bash
./scripts/bootstrap.sh --start                        # Interactive target picker on TTY; installs deps, starts Postgres, builds, adds `messenger` to PATH & runs on :8080
./scripts/bootstrap.sh --target=pi --start            # Raspberry Pi / Debian server (native Postgres + release build)
./scripts/bootstrap.sh --target=steamos --start       # Steam Deck / immutable Linux (rootless Podman + Debian 13 Distrobox)
./scripts/uninstall.sh --dry-run                      # Preview clean removal of CLI wrapper, containers, and local builds
```

### Manual Setup

```bash
# 1. Start PostgreSQL (bound to loopback 127.0.0.1:5432:5432) and the server (applies migrations automatically)
docker compose up -d
export DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger"
cargo run --locked

# 2. (Optional) Start the web dev server on http://127.0.0.1:5173
cd web && npm ci --ignore-scripts && npm run dev

# 3. (Optional) Install the native CLI manually (bootstrap.sh installs a managed ~/.local/bin/messenger wrapper by default)
cargo install --path . --bin messenger --locked
```

To serve the web app directly from `messenger-server` on a single origin, build `web/` (`npm run build`) and set `STATIC_DIR=./web/dist`.

## Component Guides

Nuanced configuration, security controls, CLI workflows, and testing instructions live in each component's directory:

- **[`src/README.md`](src/README.md)** — Core server, 1-1 & group REST/WebSocket APIs (including per-group `share_history_with_new_members`), Argon2id auth, `HttpOnly` cookie sessions + CSRF, session management & password rotation, rate limits & storage quotas, native TLS, AES-256-GCM at-rest encryption, mirrored storage (`db-engine`), environment variables, and CI/testing.
- **[`src/cli/README.md`](src/cli/README.md)** — Native `messenger` CLI usage, registration & invite codes, session management (`sessions`, `logout --all`, `change-password`), `group` workflows, `--ca-cert` TLS pinning, lossless `--image` send/download, profiles, and `admin` commands.
- **[`web/README.md`](web/README.md)** — React/TypeScript web client architecture, `HttpOnly` cookie auth & cross-tab sync, `SecurityModal` (sessions + password rotation), group modal & info drawer, lossless images, mobile support, and npm security checks.
- **[`scripts/README.md`](scripts/README.md)** — Fresh-machine bootstrap script flags, interactive target picker, Docker / rootless Podman / native PostgreSQL modes, Raspberry Pi & Steam Deck (immutable Linux + Distrobox) setup, automatic CLI `PATH` installation, `uninstall.sh`, and automated shell tests.

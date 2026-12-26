# Messenger Core Server (`src/`)

The Rust backend (`messenger-server`) is built on `axum`, `tokio`, `sqlx`, `rustls`, and `time`. It handles 1-1 and group real-time messaging, lossless image attachments, authentication, transport/at-rest encryption, and 1-to-1 dual-database mirroring.

## Group Chats API (`migrations/0005_group_chats.sql`, `src/routes/mod.rs`)

Group conversations (`kind: "group"`) support 2–64 members, validated names (1–64 Unicode scalar values, max 128 UTF-8 bytes, no control/BiDi characters), owner permissions, and deterministic ownership transfer (promoting the smallest remaining member UUID if the owner leaves):

- `POST /api/v1/conversations/group` — Create a group with `{ "name", "member_ids"?, "member_usernames"? }` (`201 Created`).
- `PATCH /api/v1/conversations/{id}` — Rename a group with `{ "name" }` (owner-only).
- `POST /api/v1/conversations/{id}/members` — Add a member with `{ "user_id"? | "username"? }` (owner-only).
- `DELETE /api/v1/conversations/{id}/members/{user_id}` — Remove a member (owner-only) or leave a group (self-leave).
- **Messaging & Images**: `POST /api/v1/messages` (or WS `send_message`) accepts `conversation_id` without `recipient_id` and fans out live frames to all group members. Lossless image uploads (`POST /api/v1/conversations/{id}/images`) and downloads (`GET /api/v1/attachments/{id}`) work identically for groups.
- **WebSocket Events**: `conversation_updated` (broadcast to current members on create, rename, add, or remove/ownership transfer) and `conversation_removed` (sent to a removed or departing member).

## Security & Authentication

- **Password Authentication (`src/crypto.rs`, `migrations/0004_auth_passwords.sql`)**:
  - Passwords (8–128 bytes) are hashed with **Argon2id** (`v0x13`, `m=19456 KiB`, `t=2`, `p=1`) and a 128-bit OS CSPRNG salt (`argon2` with `zeroize`).
  - Constant-time verification with pre-warmed dummy verification on unknown usernames (anti-enumeration), PHC parameter bounds checks, isolated registration/login Argon2 concurrency semaphores, and per-username failed-login rate limiting (`429 Too Many Requests`).
- **Sessions & Single-Use WebSocket Tickets (`src/routes/mod.rs`, `src/routes/ws.rs`)**:
  - 256-bit OS CSPRNG bearer tokens are **SHA-256 hashed at rest** in both PostgreSQL and `db-engine` with a 30-day TTL (`expires_at`), startup expired-session sweeps, and instant WebSocket eviction on `POST /api/v1/auth/logout`.
  - Browser clients exchange their bearer token for a 30-second **single-use WebSocket ticket** via `POST /api/v1/auth/ws-ticket` (`GET /ws?ticket=...`, capped at 16 active tickets/user) so long-lived bearer tokens never appear in URLs. Native CLI clients authenticate via `Authorization: Bearer`.
- **Encryption in Transit (`src/tls.rs`)**:
  - Optional native **TLS 1.3 / 1.2** via `rustls` (`TLS_CERT_PATH` + `TLS_KEY_PATH`), HSTS (`Strict-Transport-Security`), tightened TLS CSP (`connect-src 'self' wss:`), handshake/header/request timeouts, bounded concurrent connections (`2,048` global, `32` WS/user), and graceful shutdown draining.
- **Encryption at Rest (`src/crypto.rs`, `src/storage/mirrored.rs`)**:
  - When `DATA_ENCRYPTION_KEY` (32-byte key in 64-char hex or base64) is set, every message body (`enc:v1:...`) and raw binary image attachment (`MENC\x01...`) is encrypted with **AES-256-GCM** (96-bit OS CSPRNG nonces + AAD bound to `(entity_id, conversation_id)`) before hitting PostgreSQL or `db-engine`.
  - Plaintext bodies starting with `enc:v1:` or `raw:v1:` are escaped (`raw:v1:`) when encryption is disabled so they cannot poison future reads.
- **Lossless Image Attachments**:
  - Magic-byte sniffed raster formats only (`PNG`, `JPEG`, `GIF`, `WebP`, up to `10 MiB`; SVG rejected to prevent stored XSS), stored byte-for-byte with SHA-256 integrity verified on download and `Cache-Control: private, no-store` + `Content-Security-Policy: default-src 'none'; sandbox`.

## Mirrored Storage (`src/storage/`)

Every write commits to **PostgreSQL** first, then mirrors 1-for-1 into the external [`whuang602/database`](https://github.com/whuang602/database) (`db-engine`) file (`0600`, exclusively locked):

- **Shadow Verification & Redacted Telemetry**: Reads are shadow-verified against `db-engine` without failing user requests; drift snapshots recursively redact tokens, password hashes, message bodies, and raw image bytes.
- **Startup Backfill & Full Audits**: Empty `db-engine` files automatically backfill from PostgreSQL under a repeatable-read snapshot. `GET /api/v1/storage/validation` and `POST /api/v1/storage/audit` (gated by `ADMIN_TOKEN`) expose live parity metrics and full row/index audits.
- **External `db-engine` Updates**: Pull upstream changes with `cargo update -p db-engine`, or test a local checkout via `[patch."https://github.com/whuang602/database.git"]` in `.cargo/config.toml`.

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://messenger:...@localhost:5432/messenger` | Authoritative PostgreSQL connection string |
| `CUSTOM_DB_PATH` | `./messenger_custom.db` | Mirrored `db-engine` file path (`0600`, exclusive lock) |
| `MESSENGER_BIND_ADDR` / `PORT` | `0.0.0.0:8080` | Server listen address / fallback port |
| `DATA_ENCRYPTION_KEY` | *(unset)* | 32-byte key (64 hex chars or base64) enabling AES-256-GCM at rest |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | *(unset)* | PEM cert chain + private key enabling native HTTPS/WSS (`rustls`) |
| `ADMIN_TOKEN` | *(unset)* | Bearer token enabling `/api/v1/storage/*` parity & audit endpoints |
| `STATIC_DIR` | *(unset)* | Optional built `web/dist` directory served on the same origin |
| `ALLOWED_ORIGINS` | `*` | Comma-separated CORS allowlist (set explicitly in production) |
| `MIRROR_MODE` | `sync` | `sync`, `async`, or `write_only` |

## Testing & CI

GitHub Actions (`.github/workflows/ci.yml`) runs strict locked Rust checks, full PostgreSQL integration tests, web checks, and `scripts/bootstrap.sh` lint checks on every push and PR:

```bash
# Postgres-free unit + standalone db-engine tests
cargo test --locked --lib && cargo test --locked --test custom_db_tests

# Full Rust suite (server, TLS, WebSocket, CLI, Postgres <-> db-engine parity)
TEST_DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger" cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

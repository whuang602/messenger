# Messenger Core Server (`src/`)

The Rust backend (`messenger-server`) is built on `axum`, `tokio`, `sqlx`, `rustls`, and `time`. It handles 1-1 and group real-time messaging, lossless image attachments, authentication and session management, transport/at-rest encryption, and 1-to-1 dual-database mirroring.

## Group Chats API (`migrations/0005_group_chats.sql`, `migrations/0006_group_history_visibility.sql`, `src/routes/conversations.rs`, `src/routes/messages.rs`)

Group conversations (`kind: "group"`) support 2–64 members, validated names (1–64 Unicode scalar values, max 128 UTF-8 bytes, no control/BiDi characters), owner permissions, per-group pre-join history visibility, and deterministic ownership transfer (promoting the smallest remaining member UUID if the owner leaves):

- `POST /api/v1/conversations/group` — Create a group with `{ "name", "member_ids"?, "member_usernames"?, "share_history_with_new_members"? }` (`201 Created`).
- `PATCH /api/v1/conversations/{id}` — Rename a group and/or toggle pre-join history visibility with `{ "name"?, "share_history_with_new_members"? }` (owner-only).
- `POST /api/v1/conversations/{id}/members` — Add a member with `{ "user_id"? | "username"? }` (owner-only).
- `DELETE /api/v1/conversations/{id}/members/{user_id}` — Remove a member (owner-only) or leave a group (self-leave).
- **Pre-Join History Visibility**: `share_history_with_new_members` defaults to `false` so newly added members only see messages and attachments sent after they join unless the group owner enables it on creation or via `PATCH /api/v1/conversations/{id}`.
- **Messaging & Images**: `POST /api/v1/messages` (or WS `send_message`) accepts `conversation_id` without `recipient_id` and fans out live frames to all group members. Lossless image uploads (`POST /api/v1/conversations/{id}/images`) and downloads (`GET /api/v1/attachments/{id}`) work identically for groups.
- **WebSocket Events**: `conversation_updated` (broadcast to current members on create, rename, settings change, add, or remove/ownership transfer) and `conversation_removed` (sent to a removed or departing member).

## Security & Authentication

- **Password Authentication (`src/crypto.rs`, `migrations/0004_auth_passwords.sql`)**:
  - Passwords (8–128 bytes) are hashed with **Argon2id** (`v0x13`, `m=19456 KiB`, `t=2`, `p=1`) and a 128-bit OS CSPRNG salt (`argon2` with `zeroize`).
  - Constant-time verification with pre-warmed dummy verification on unknown usernames (anti-enumeration), PHC parameter bounds checks, isolated registration/login Argon2 concurrency semaphores, and failed-login rate limiting scoped by `(ip, username)` alongside per-IP and per-username caps (`429 Too Many Requests`).
- **Registration Controls & Abuse Hardening (`src/config.rs`, `src/routes/auth.rs`, `src/routes/rate_limit.rs`, `docker-compose.yml`)**:
  - Gate account creation via `ALLOW_REGISTRATION` (`true` by default) and `REGISTRATION_INVITE_CODE` (optional constant-time verified invite code passed as `invite_code` to `POST /api/v1/users/register`; returns `403 Forbidden` when disabled or invalid). `GET /health` exposes `registration_mode` (`"open"`, `"invite_only"`, or `"disabled"`).
  - Per-user 60-second sliding-window rate limits cap message sends (`MAX_MESSAGES_PER_MINUTE`, default `120`) and image uploads (`MAX_ATTACHMENTS_PER_MINUTE`, default `30`), returning `429 Too Many Requests` (`0` disables).
  - A global attachment storage quota (`MAX_TOTAL_ATTACHMENT_BYTES`, default `1073741824` / 1 GiB; `0` disables) caps cumulative stored image bytes across the server, returning `507 Insufficient Storage` when exceeded.
  - `docker-compose.yml` binds PostgreSQL strictly to loopback (`127.0.0.1:5432:5432`) so the database port is not exposed on external network interfaces.
- **Sessions, `HttpOnly` Cookie Auth, CSRF & Single-Use WS Tickets (`migrations/0007_session_management.sql`, `src/routes/auth.rs`, `src/routes/extractors.rs`, `src/routes/state.rs`, `src/routes/ws.rs`)**:
  - 256-bit OS CSPRNG session tokens are **SHA-256 hashed at rest** in both PostgreSQL and `db-engine` with a 30-day absolute TTL (`expires_at`), a sliding idle TTL (`SESSION_IDLE_TTL_DAYS`, default `7` days; `last_seen_at` touched every 5 minutes), startup expired-session sweeps, and instant WebSocket/ticket eviction on revocation.
  - Same-origin browser clients opt into **`HttpOnly; SameSite=Strict` cookies (`messenger_session`)** via `X-Auth-Mode: cookie` (omitting raw tokens from JSON responses and enforcing same-origin `Origin` / `Sec-Fetch-Site` CSRF checks on every mutating cookie request). Cross-origin browsers and the native CLI authenticate with `Authorization: Bearer`.
  - Session lifecycle endpoints: `GET /api/v1/sessions`, `DELETE /api/v1/sessions/{id}`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/logout-all` (`{ "keep_current": bool }`), `POST /api/v1/auth/change-password` (verifies current Argon2id password, updates hash, and optionally rotates current session while revoking siblings), and `POST /api/v1/admin/users/{id}/revoke-sessions` (gated by `ADMIN_TOKEN`).
  - Browser clients exchange their session (cookie or bearer) for a 30-second **single-use WebSocket ticket** via `POST /api/v1/auth/ws-ticket` (`GET /ws?ticket=...`, capped at 16 active tickets/user) so long-lived tokens never appear in URLs.
- **Encryption in Transit (`src/tls.rs`)**:
  - Optional native **TLS 1.3 / 1.2** via `rustls` (`TLS_CERT_PATH` + `TLS_KEY_PATH`), HSTS (`Strict-Transport-Security`), tightened TLS CSP (`connect-src 'self' wss:`), handshake/header/request timeouts, bounded concurrent connections (`2,048` global, `32` WS/user), and graceful shutdown draining.
- **Encryption at Rest & Key Rotation (`src/crypto.rs`, `src/storage/mirrored/`)**:
  - Configure `DATA_ENCRYPTION_KEYS="k2:<64-hex-or-b64>,v1:<old-key>"` (first entry is the active write key; remaining entries are read-only decrypt keys) or legacy single-key `DATA_ENCRYPTION_KEY` (implicitly key ID `"v1"`). Setting both fails closed at startup. **Never reuse a key ID with different key bytes** (especially `"v1"` when migrating off legacy `DATA_ENCRYPTION_KEY`): rotation tracks progress by key-ID prefix, so every new key must use a fresh key ID (e.g. `"k2"`, `"k3"`).
  - Every new message body (`enc:v2:<kid>:<b64>`) and raw binary image attachment (`MENC\x02<kid_len><kid><nonce><ct>`) is encrypted with **AES-256-GCM** (96-bit OS CSPRNG nonces + AAD bound to `(kid, entity_id, conversation_id)`) before hitting PostgreSQL or `db-engine`. Legacy `enc:v1:` and `MENC\x01` rows decrypt transparently when key ID `"v1"` is in the ring. **Upgrade note:** writing `enc:v2:` / `MENC\x02` is a one-way format upgrade — rolling back to a pre-key-ring binary will fail to decrypt newly written v2 rows.
  - Plaintext bodies starting with `enc:` or `raw:` are escaped (`raw:v1:`) when encryption is disabled so current and future storage prefixes can never collide with user text.
  - Rotate existing rows in bounded batches through `MirroredStore` (preserving 100% PostgreSQL ↔ `db-engine` parity) via `POST /api/v1/storage/reencrypt` (`ADMIN_TOKEN`) or offline via `messenger-server --reencrypt-at-rest`. Completing rotation automatically triggers an online `db-engine` compaction once to reclaim superseded frames from `messenger_custom.db` (note that SSD blocks, filesystem snapshots, backups, and PostgreSQL WAL/MVCC tuples may still retain prior copies; run `VACUUM FULL messages, attachments;` in PostgreSQL if rotating away from a compromised key). Always run `POST /api/v1/storage/audit` and verify `in_sync: true` with zero decryption discrepancies before dropping retired keys from `DATA_ENCRYPTION_KEYS`.
- **Lossless Image & Encrypted Blob Attachments (`src/routes/attachments.rs`)**:
  - Lossless image uploads (`POST /api/v1/conversations/{id}/images`) accept magic-byte sniffed raster formats only (`PNG`, `JPEG`, `GIF`, `WebP`, up to `10 MiB`; SVG rejected to prevent stored XSS), stored byte-for-byte with SHA-256 integrity verified on download and `Cache-Control: private, no-store` + `Content-Security-Policy: default-src 'none'; sandbox`.
  - Opaque encrypted blob uploads (`POST /api/v1/conversations/{id}/blobs`) accept `16 B` to `10 MiB + 16 B` ciphertext payloads without raster sniffing, storing generic `application/octet-stream` / `encrypted.bin` metadata under the same membership, rate-limit, and global quota checks and serving downloads with `Content-Disposition: attachment`.
- **End-to-End Encryption (E2EE) Backend Foundation (`migrations/0009_e2ee_keys.sql`, `src/e2ee.rs`, `src/routes/e2ee.rs`, `src/storage/postgres_e2ee.rs`, `src/storage/mirrored/e2ee.rs`)**:
  - Untrusted key/device directory mirrored 1-for-1 into `db-engine` (`user_identities`, `user_devices`, `conversation_key_envelopes`, `user_key_backups`) with strict canonical base64 P-256 key/signature/nonce validation and `wrapped_key`/`ciphertext` redaction in `Debug`, telemetry, and audit snapshots.
  - Identity & device lifecycle: `PUT /api/v1/e2ee/identity` (`reset: true` requires current password re-authentication, atomically revokes active devices, and clears stale backups), `GET /api/v1/e2ee/users/{id}/bundle`, `POST /api/v1/e2ee/bundles`, `POST/GET /api/v1/e2ee/devices`, and `DELETE /api/v1/e2ee/devices/{device_id}`.
  - Atomic conversation epochs & envelopes: `POST /api/v1/conversations/{id}/e2ee/epochs` (CAS on `expected_current_epoch`, broadcasts `ServerWsMessage::EpochRotated` to committed members, enforces active-device membership and sender/target `min_e2ee_epoch` for historical backfill, and allows group owners to supersede third-party backfill slots), `POST /api/v1/conversations/{id}/e2ee/envelopes`, and `GET /api/v1/conversations/{id}/e2ee/envelopes?device_id=...` (strict caller device ownership check).
  - Optimistic-locking Recovery Key backups (`PUT/GET/DELETE /api/v1/e2ee/backup`, `expected_version` CAS, up to `2 MiB`; `DELETE` requires current password to guard against accidental deletion — note that active sessions can still `PUT` backup updates for seamless device sync) and `32 KiB` body cap for `application/x-e2ee-v1` messages (aligned with `96 KiB` WebSocket frames; requires `current_e2ee_epoch > 0`, and once `current_e2ee_epoch > 0` plaintext messages/images are rejected with `409 e2ee_required`). See [`docs/e2ee-threat-model.md`](../docs/e2ee-threat-model.md) for the web client threat model and browser-delivered JS trust assumptions.

## Mirrored Storage (`src/storage/`)

Every write commits to **PostgreSQL** first, then mirrors 1-for-1 into the external [`whuang602/database`](https://github.com/whuang602/database) (`db-engine` v0.2, Format v2) file opened natively with `0600` permissions, `O_NOFOLLOW` symlink refusal, exclusive OS file locking, and automatic torn-tail crash recovery:

- **Indexed Concurrent Reads & Atomic Batches**: `db-engine` v0.2 maintains an in-memory `BTreeMap` index for `O(log N)` lookups and ordered prefix scans (`scan_prefix`), eliminating legacy global JSON index arrays. Writes commit as atomic single-frame CRC-32 `WriteBatch` operations on a dedicated FIFO worker thread, while reads execute concurrently via lock-free positional `pread` on Unix without queueing behind writes.
- **Online Compaction & Live Metrics**: The write worker automatically runs online compaction when dead bytes cross reclaim thresholds (2 MiB + >= 25% dead, or 16 MiB), and `GET /api/v1/storage/validation` exposes `custom_db_live_bytes`, `custom_db_dead_bytes`, `custom_db_live_keys`, `custom_db_recovered_bytes`, and `custom_db_compactions` alongside parity telemetry.
- **Shadow Verification & Redacted Telemetry**: Reads are shadow-verified against `db-engine` without failing user requests; drift snapshots recursively redact tokens, password hashes, message bodies, and raw image bytes.
- **Startup Backfill, Full Audits & v1 → v2 Upgrade**: Empty `db-engine` files automatically backfill from PostgreSQL under a repeatable-read snapshot. Format v1 database files from `db-engine` v0.1 are rejected on open with an actionable error — remove or archive any legacy v1 file before restarting so startup backfill rebuilds it cleanly in Format v2 from PostgreSQL. `GET /api/v1/storage/validation`, `POST /api/v1/storage/audit`, and `POST /api/v1/storage/reencrypt` (gated by `ADMIN_TOKEN`) expose live parity metrics, full row/index audits, and batched at-rest key rotation.
- **External `db-engine` Updates**: Update the pinned `rev` commit SHA for `db-engine` in `Cargo.toml` and run `cargo update -p db-engine`, or test a local checkout via `[patch."https://github.com/whuang602/database.git"]` in `.cargo/config.toml`.

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://messenger:...@localhost:5432/messenger` | Authoritative PostgreSQL connection string |
| `PG_MAX_CONNECTIONS` | `16` | PostgreSQL connection pool size |
| `CUSTOM_DB_PATH` | `./messenger_custom.db` | Mirrored `db-engine` file path (`0600`, exclusive lock) |
| `MIRROR_MODE` | `sync` | `sync`, `async`, `write_only`, or `disabled` |
| `MIRROR_BACKFILL_ON_START` | `true` | Backfill empty `db-engine` from PostgreSQL on startup |
| `MAX_DISCREPANCY_LOG` | `200` | Maximum redacted parity discrepancy entries kept in memory |
| `MESSENGER_BIND_ADDR` / `PORT` | `0.0.0.0:8080` | Server listen address / fallback port |
| `DATA_ENCRYPTION_KEYS` | *(unset)* | Comma-separated `<kid>:<32B hex/b64>` key ring (first entry active; supports rotation) |
| `DATA_ENCRYPTION_KEY` | *(unset)* | Legacy single 32-byte key (64 hex chars or base64, mapped to key ID `"v1"`) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | *(unset)* | PEM cert chain + private key enabling native HTTPS/WSS (`rustls`) |
| `SECURE_COOKIES` | *(auto: `true` with TLS or HTTPS-only `ALLOWED_ORIGINS`)* | Override `Secure` attribute on `HttpOnly` session cookies (always enabled with native TLS; set `true` behind TLS-terminating reverse proxies) |
| `SESSION_IDLE_TTL_DAYS` | `7` | Sliding idle expiration in days for sessions (capped at 30d absolute TTL; `0` disables) |
| `ADMIN_TOKEN` | *(unset)* | Bearer token enabling `/api/v1/storage/*` and `/api/v1/admin/users/{id}/revoke-sessions` |
| `ALLOW_REGISTRATION` | `true` | Set `false` to disable new user registration (`403`) |
| `REGISTRATION_INVITE_CODE` | *(unset)* | Optional invite code required by `POST /api/v1/users/register` (`403` on mismatch) |
| `MAX_MESSAGES_PER_MINUTE` | `120` | Per-user message send rate limit per minute (`429`; `0` disables) |
| `MAX_ATTACHMENTS_PER_MINUTE` | `30` | Per-user image upload rate limit per minute (`429`; `0` disables) |
| `MAX_TOTAL_ATTACHMENT_BYTES` | `1073741824` (1 GiB) | Global attachment storage quota in bytes (`507`; `0` disables) |
| `STATIC_DIR` | *(unset)* | Optional built `web/dist` directory served on the same origin |
| `ALLOWED_ORIGINS` | *(unset — local dev, no credentials)* | Comma-separated CORS allowlist (literal `*` is rejected; explicit origins enable credentialed CORS) |

## Testing & CI

GitHub Actions (`.github/workflows/ci.yml`) runs strict `--locked` Rust checks, `cargo-deny` supply-chain audits (`advisories`, `licenses`, `bans`, `sources`), full PostgreSQL integration tests, web lint/test/build/audit checks, and shell syntax, ShellCheck, and regression tests (`scripts/test_bootstrap.sh`) on every push and PR:

```bash
# Postgres-free unit + standalone db-engine tests
cargo test --locked --lib && cargo test --locked --test custom_db_tests

# Full Rust suite (server, TLS, WebSocket, CLI, Postgres <-> db-engine parity)
TEST_DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger" cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

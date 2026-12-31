# Messenger Web Client (`web/`)

Responsive React + TypeScript + Vite web frontend for `messenger-server` with zero third-party runtime requests and strict supply-chain pinning (`react` + `react-dom` only at runtime).

## Features

- **Floating Canvas UI, Dark Mode & 7 Accents**: Floating workspace layout with a collapsible desktop sidebar (`⌘\` / `Ctrl+\`), translucent floating avatar/group-stack chat header, frameless radial-spotlight sign-in screen, **System / Light / Dark** theme support, and **7 contrast-checked accent colors** (persisted in `localStorage` and applied pre-paint without inline scripts).
- **Consolidated Settings Gear (`⚙`), Security & Developer Menu**: Theme, accent swatches, **Security** (`SecurityModal`), Sign out, and an expandable **Developer** sub-menu (holding **DB Parity Inspector** in the workspace and **Server URL** configuration on the auth screen) are consolidated behind a single gear icon.
- **`HttpOnly` Cookie Auth, Cross-Tab Sync & Single-Use WS Tickets**: Same-origin sessions authenticate via `HttpOnly; SameSite=Strict` cookies (`X-Auth-Mode: cookie`, `credentials: 'include'`) so raw session tokens never reach JavaScript or `localStorage`, with `BroadcastChannel` + `storage` cross-tab login/logout/rotation sync (and bearer fallback for explicit cross-origin Server URLs). Live `/health` status displays TLS, at-rest encryption, and `registration_mode` (open, invite-only with an **Invite code** field, or disabled). WebSocket connections mint a 30-second single-use ticket via `POST /api/v1/auth/ws-ticket` (`?ticket=`) with a 15-second fetch timeout and automatic reconnect backoff.
- **Account Security Modal (`SecurityModal`)**: Accessible under `⚙ Settings → Security`, letting users inspect active sessions, revoke individual/other/all sessions, and change their password with optional session rotation and sibling revocation.
- **Real-Time 1-1 & Group Messaging + Offline Queue Sync**: Optimistic sending, `message_ack`, live `Delivered` receipts for 1-1 DMs, sender-attributed group timelines, HTTP fallback while reconnecting, inline Retry/Discard, friendly rate-limit (`429` / `rate_limited`) and attachment storage-quota (`507`) feedback, and automatic initial-history + forward re-sync when offline WebSocket frames arrive before history loads or when tabs regain visibility.
- **Group Chats Modal & Info Drawer (`GroupModal`, `GroupInfoDrawer`)**: Create groups with searchable multi-user selection and a **Share prior history with new members** option (default off) in `GroupModal`; tap the floating group header to inspect members with owner badges, rename groups, toggle **New member history** (`PATCH /api/v1/conversations/{id}`, read-only for non-owners), add/remove members (owner-only), or leave a group in `GroupInfoDrawer`, with live `conversation_updated` and `conversation_removed` WebSocket synchronization and full keyboard/focus-trap accessibility.
- **Lossless Image Transfer via `+` Composer Menu**: Vertically centered circular `+` attachment button opening a popover menu (**Upload image**), alongside clipboard-paste upload of unmodified raster bytes (`PNG`, `JPEG`, `GIF`, `WebP` up to 10 MiB) in both 1-1 and group threads with inline preview, one-click download, strict client-side raster MIME allowlist enforcement before creating `blob:` URLs, and automatic `blob:` URL revocation.
- **Polished Timeline & Drafts**: Calendar date dividers (`Today`, `Yesterday`), 5-minute same-sender grouping, per-thread drafts (`Draft:` sidebar previews), conversation search (`⌘K`/`Ctrl+K`, auto-expands collapsed sidebar), paginated history (`before_seq`/`has_more`), and live unread counts.
- **DB Parity Inspector (Developer)**: Accessible under `⚙ Settings → Developer → DB Parity Inspector` (requires `ADMIN_TOKEN`, stored origin-scoped in `sessionStorage`), showing live PostgreSQL vs. `db-engine` stats and one-click 1-to-1 audits.
- **Mobile & Accessible**: Full-bleed single-pane mobile layout, `visualViewport` keyboard sizing (`--vvh`), hardware Back button support (`popstate`), safe-area insets, touch targets, installable web manifest with PNG icons (no service worker yet), native system font stack (zero CDN/font requests), `strict-origin` referrer, and WCAG AA contrast.

## Requirements

- **Node.js >= 22.18.0** (enforced via `engines` + `engine-strict`).
- Supply-chain policy in [`.npmrc`](./.npmrc): `save-exact=true`, `ignore-scripts=true`, `registry=https://registry.npmjs.org/`, `engine-strict=true`, `audit=true`, `audit-level=low`.

## Local Development

Start PostgreSQL and `messenger-server` from the repository root (see [the root README Quick Start](../README.md#quick-start)), then launch the Vite dev server:

```bash
cd web
npm ci --ignore-scripts
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api`, `/health`, and `/ws` to `http://127.0.0.1:8080` (override with `VITE_API_TARGET`). Opt into LAN access explicitly with `npm run dev -- --host` only on a trusted network.

## Scripts

```bash
npm run dev          # Vite dev server on 127.0.0.1:5173 (add `-- --host` for LAN)
npm test             # Zero-dependency unit tests (Node 22 built-in test runner)
npm run lint         # oxlint
npm run build        # Type-check (tsc -b) + production bundle in dist/
npm run preview      # Preview production build
npm run verify:deps  # Verify 0 npm advisories and cryptographic registry signatures
```

# Messenger Web Client

Responsive web frontend for `messenger-server` built with React, TypeScript, Vite, and Vanilla CSS.

## Features

- **Account Registration & Sign-In**: Create or log in to a username with live `/health` server status and configurable Server URL (defaults to Vite dev proxy / same origin).
- **Real-Time 1-1 Messaging**: WebSocket delivery (`/ws`) with optimistic sending, `message_ack` confirmation, live `✓✓ Delivered` receipts, automatic HTTP fallback while the socket is reconnecting, and inline Retry / Discard for failed sends. On reconnect or when the tab returns to visibility, the directory, conversation list, and open thread's history automatically re-sync forward (and you can also switch threads or press **Sync**).
- **Polished Timeline & Drafts**: Calendar date dividers (`Today`, `Yesterday`, formatted dates), compact consecutive-message grouping within 5-minute windows, per-conversation unsent drafts preserved across thread switches (with `Draft:` previews in the sidebar), conversation search with `⌘K` / `Ctrl+K` quick focus, and live unread counts in the browser tab title.
- **Paginated History**: Loads the latest 50 messages via `before_seq` and supports loading older messages on demand with `has_more`.
- **User Directory & Direct Chats**: Browse/filter registered users and open canonical 1-1 threads.
- **DB Parity Inspector**: Slide-over drawer (requires `ADMIN_TOKEN`) displaying live PostgreSQL vs `whuang602/database` (`db-engine`) stats and one-click full 1-to-1 audits.
- **Mobile & Installable**: Responsive single-pane mobile layout, `visualViewport`-tracked software keyboard sizing (`--vvh`) alongside `interactive-widget=resizes-content`, hardware/browser Back button support (`history.pushState` / `popstate`) for returning from a thread or closing the drawer, safe-area (notch) insets, 44px touch targets and 16px inputs on touch devices (no iOS auto-zoom), and a web app manifest with real PNG icons (`icon-192.png`, `icon-512.png`, `icon-maskable-512.png`, 180px `apple-touch-icon.png`) so it can be added to a home screen. **There is no service worker yet**, so there is no offline mode or install-time caching; the app needs the server to be reachable.
- **Accessible & Private**: Native system font stack (`-apple-system`, `Segoe UI`, `Roboto`, ...) with **zero third-party runtime requests** (no Google Fonts or CDNs), `referrer` policy `strict-origin`, WCAG AA text contrast, dedicated live-region announcements for newly arriving messages, `prefers-reduced-motion` support, background `inert` trapping, and a focus-trapped, Escape-dismissable parity drawer.

## Requirements

- **Node.js >= 22.0.0** (enforced via `engines` + `engine-strict`).
- npm. Dependencies are pinned exactly; see [`.npmrc`](./.npmrc):
  - `save-exact=true` — no `^`/`~` ranges when adding packages.
  - `ignore-scripts=true` — dependency install/postinstall scripts never run.
  - `registry=https://registry.npmjs.org/` — a single, explicit registry.
  - `engine-strict=true` — installs fail on an unsupported Node version.

## Local Development

1. Start PostgreSQL and the Rust backend from the repo root:
   ```bash
   docker compose up -d
   export DATABASE_URL="postgres://messenger:messenger_dev_password@localhost:5432/messenger"
   export ADMIN_TOKEN="dev-admin-secret"
   cargo run
   ```

2. Start the Vite dev server in `web/`:
   ```bash
   cd web
   npm ci
   npm run dev
   ```
   Open `http://127.0.0.1:5173`. The dev server binds to **loopback (`127.0.0.1:5173`) only** by default. To test from a phone or another machine on your LAN, opt in explicitly with `npm run dev -- --host` (this exposes the dev proxy and backend to your network, so only do it on a trusted network). Vite proxies `/api`, `/health`, and `/ws` to `http://127.0.0.1:8080` (override with `VITE_API_TARGET`).

3. Open a second browser tab or private window to register a second user and test live 1-1 messaging, offline delivery, and DB parity audits.

## Scripts

```bash
npm run dev          # Start Vite dev server on 127.0.0.1:5173 (add `-- --host` for LAN)
npm test             # Zero-dependency unit tests (Node 22 built-in test runner)
npm run lint         # Run oxlint
npm run build        # Type-check (tsc -b) and produce static bundle in dist/
npm run preview      # Preview production build
npm run verify:deps  # Verify 0 npm advisories and cryptographic registry signatures
```

## Testing

`npm test` runs `node --test --experimental-strip-types 'src/**/*.test.ts'` using Node 22's built-in test runner — no extra test dependencies are installed.

## Admin Token Handling

The DB Parity drawer stores the admin bearer token in `sessionStorage` together with the server origin it was entered for; a token saved for one server is discarded if the Server URL changes. Nothing is fetched when the drawer opens — click **Load** (or **Refresh Stats** / **Run 1-to-1 Audit**) to query the admin endpoints.

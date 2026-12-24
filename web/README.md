# Messenger Web Client

Responsive, PWA-ready web frontend for `messenger-server` built with React, TypeScript, Vite, and Vanilla CSS.

## Features

- **Account Registration & Sign-In**: Create or log in to a username with live `/health` server status and configurable Server URL (defaults to Vite dev proxy / same origin).
- **Real-Time 1-1 Messaging**: WebSocket delivery (`/ws`) with optimistic sending, `message_ack` confirmation, live `✓✓ Delivered` receipts, automatic HTTP fallback while reconnecting, and offline catch-up.
- **Paginated History**: Loads the latest 50 messages via `before_seq` and supports loading older messages on demand with `has_more`.
- **User Directory & Direct Chats**: Browse/filter registered users and open canonical 1-1 threads.
- **DB Parity Inspector**: Slide-over drawer (requires `ADMIN_TOKEN`) displaying live PostgreSQL vs `whuang602/database` (`db-engine`) stats and one-click full 1-to-1 audits.
- **Mobile & PWA Ready**: Responsive single-pane mobile layout, `viewport-fit=cover` safe-area support, and `manifest.webmanifest` — builds to a static `dist/` bundle ready for home-screen install or wrapping with Capacitor.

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
   Open `http://localhost:5173`. Vite proxies `/api`, `/health`, and `/ws` to `http://127.0.0.1:8080` (override with `VITE_API_TARGET`).

3. Open a second browser tab or private window to register a second user and test live 1-1 messaging, offline delivery, and DB parity audits.

## Scripts

```bash
npm run dev          # Start Vite dev server on :5173
npm run lint         # Run oxlint
npm run build        # Type-check (tsc -b) and produce static bundle in dist/
npm run preview      # Preview production build
npm run verify:deps  # Verify 0 npm advisories and cryptographic registry signatures
```

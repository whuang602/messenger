# syntax=docker/dockerfile:1

# ---- Stage 1: Build static web frontend ----
FROM node:22-alpine AS web-builder
WORKDIR /app/web

COPY web/.npmrc web/package.json web/package-lock.json ./
RUN npm ci

COPY web/ ./
RUN npm run build

# ---- Stage 2: Build Rust server binary ----
FROM rust:1-bookworm AS rust-builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src

RUN cargo build --release --locked --bin messenger-server

# ---- Stage 3: Minimal non-root runtime image ----
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /app messenger

WORKDIR /app
COPY --from=rust-builder /app/target/release/messenger-server /app/messenger-server
COPY --from=web-builder /app/web/dist /app/static

RUN chown -R messenger:messenger /app
USER messenger

ENV PORT=8080 \
    STATIC_DIR=/app/static \
    CUSTOM_DB_PATH=/tmp/messenger_custom.db \
    MIRROR_MODE=sync \
    MIRROR_BACKFILL_ON_START=true \
    RUST_LOG=messenger_server=info,tower_http=info

EXPOSE 8080
ENTRYPOINT ["/app/messenger-server"]

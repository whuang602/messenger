use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use messenger_server::config::Config;
use messenger_server::crypto;
use messenger_server::routes::{AppState, build_router_with_options};
use messenger_server::storage::custom_db::CustomDbStore;
use messenger_server::storage::mirrored::MirroredStore;
use messenger_server::storage::postgres::PostgresStore;
use messenger_server::tls;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("messenger_server=info,tower_http=info")),
        )
        .init();

    let config = Config::from_env().map_err(|e| format!("configuration error: {e}"))?;
    let tls_enabled = config.tls_enabled();
    let secure_cookies = config.effective_secure_cookies();
    let encryption_at_rest = config.data_cipher.is_some();

    let registration_mode = if !config.allow_registration {
        "disabled"
    } else if config.registration_invite_code.is_some() {
        "invite_only"
    } else {
        "open"
    };

    tracing::info!(
        bind_addr = %config.bind_addr,
        custom_db_path = %config.custom_db_path.display(),
        mirror_mode = ?config.mirror_mode,
        pg_max_connections = config.pg_max_connections,
        admin_endpoints_enabled = config.admin_token.is_some(),
        cors_restricted = config.allowed_origins.is_some(),
        static_dir = ?config.static_dir.as_ref().map(|p| p.display().to_string()),
        backfill_custom_db_on_start = config.backfill_custom_db_on_start,
        tls_enabled,
        secure_cookies,
        encryption_at_rest,
        registration_mode,
        max_messages_per_minute = config.max_messages_per_minute,
        max_attachments_per_minute = config.max_attachments_per_minute,
        max_total_attachment_bytes = config.max_total_attachment_bytes,
        session_idle_ttl_days = config.session_idle_ttl_days,
        "starting messenger-server"
    );

    if config.static_dir.is_some() && config.allowed_origins.is_none() {
        tracing::warn!(
            "STATIC_DIR is set without ALLOWED_ORIGINS; CORS permits any origin — set ALLOWED_ORIGINS in production"
        );
    }
    if !encryption_at_rest {
        tracing::warn!(
            "DATA_ENCRYPTION_KEY is not set; message bodies and image attachments will be stored unencrypted at rest"
        );
    }
    if !tls_enabled {
        tracing::warn!(
            "TLS_CERT_PATH / TLS_KEY_PATH are not set; serving plaintext HTTP/WS (enable TLS or terminate TLS via reverse proxy / Tailscale)"
        );
    }

    let tls_config = match (&config.tls_cert_path, &config.tls_key_path) {
        (Some(cert_path), Some(key_path)) => Some(
            crypto::load_tls_server_config(cert_path, key_path)
                .map_err(|e| format!("TLS configuration error: {e}"))?,
        ),
        _ => None,
    };

    let pool = PgPoolOptions::new()
        .max_connections(config.pg_max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Some(Duration::from_secs(300)))
        .connect(&config.database_url)
        .await?;

    let pg_store = PostgresStore::new(pool.clone());
    let custom_store = CustomDbStore::open(&config.custom_db_path)?;
    let mirrored = MirroredStore::new_with_mode(
        pg_store,
        custom_store,
        config.max_discrepancy_log,
        config.mirror_mode,
    )
    .with_cipher(config.data_cipher)
    .with_session_idle_ttl_days(config.session_idle_ttl_days);
    mirrored.migrate().await?;

    if config.backfill_custom_db_on_start {
        let summary = mirrored.backfill_custom_db_if_empty().await?;
        if !summary.skipped
            && (summary.users > 0
                || summary.sessions > 0
                || summary.conversations > 0
                || summary.messages > 0
                || summary.read_cursors > 0
                || summary.attachments > 0)
        {
            tracing::info!(
                users = summary.users,
                sessions = summary.sessions,
                conversations = summary.conversations,
                messages = summary.messages,
                read_cursors = summary.read_cursors,
                attachments = summary.attachments,
                "backfilled empty custom db from postgres"
            );
        }
    }

    let state = AppState::with_admin_token(mirrored.clone(), config.admin_token)
        .with_tls_enabled(tls_enabled)
        .with_secure_cookies(secure_cookies)
        .with_allow_registration(config.allow_registration)
        .with_registration_invite_code(config.registration_invite_code)
        .with_max_messages_per_minute(config.max_messages_per_minute)
        .with_max_attachments_per_minute(config.max_attachments_per_minute)
        .with_max_total_attachment_bytes(config.max_total_attachment_bytes)
        .with_session_idle_ttl_days(config.session_idle_ttl_days)
        .with_allowed_origins(config.allowed_origins.clone());
    let shutdown_hub = state.hub.clone();
    crypto::warm_up_dummy_hash();
    let app = build_router_with_options(
        state,
        config.allowed_origins.as_deref(),
        config.static_dir.as_deref(),
    );
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let signal_hub = shutdown_hub.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown triggered; closing active websocket connections");
        let closed_ws = signal_hub.shutdown_all();
        if closed_ws > 0 {
            tracing::info!(closed_ws, "signaled active websocket connections to close");
        }
        let _ = shutdown_tx.send(true);
    });

    let wait_shutdown = {
        let mut rx = shutdown_rx;
        async move {
            if *rx.borrow() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    return;
                }
            }
        }
    };

    if let Some(tls_config) = tls_config {
        tracing::info!(addr = %local_addr, "listening for HTTPS and WSS connections");
        tls::serve_tls(listener, app, tls_config, wait_shutdown).await?;
    } else {
        tracing::info!(addr = %local_addr, "listening for HTTP and WebSocket connections");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(wait_shutdown)
        .await?;
    }

    tracing::info!("closing remaining websocket connections and shutting down storage");
    let closed_ws = shutdown_hub.shutdown_all();
    if closed_ws > 0 {
        tracing::info!(closed_ws, "signaled remaining websocket connections to close");
    }
    mirrored.shutdown().await;
    pool.close().await;
    tracing::info!("shutdown complete");

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT"),
        _ = terminate => tracing::info!("received SIGTERM"),
    }
}

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use messenger_server::config::Config;
use messenger_server::routes::{AppState, build_router_with_options};
use messenger_server::storage::custom_db::CustomDbStore;
use messenger_server::storage::mirrored::MirroredStore;
use messenger_server::storage::postgres::PostgresStore;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("messenger_server=info,tower_http=info")),
        )
        .init();

    let config = Config::from_env().map_err(|e| format!("configuration error: {e}"))?;

    tracing::info!(
        bind_addr = %config.bind_addr,
        custom_db_path = %config.custom_db_path.display(),
        mirror_mode = ?config.mirror_mode,
        pg_max_connections = config.pg_max_connections,
        admin_endpoints_enabled = config.admin_token.is_some(),
        cors_restricted = config.allowed_origins.is_some(),
        static_dir = ?config.static_dir.as_ref().map(|p| p.display().to_string()),
        backfill_custom_db_on_start = config.backfill_custom_db_on_start,
        "starting messenger-server"
    );

    if config.static_dir.is_some() && config.allowed_origins.is_none() {
        tracing::warn!(
            "STATIC_DIR is set without ALLOWED_ORIGINS; CORS permits any origin — set ALLOWED_ORIGINS in production"
        );
    }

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
    );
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

    let state = AppState::with_admin_token(mirrored.clone(), config.admin_token);
    let app = build_router_with_options(
        state,
        config.allowed_origins.as_deref(),
        config.static_dir.as_deref(),
    );
    let listener = TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening for HTTP and WebSocket connections");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("shutting down mirrored storage and postgres pool");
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

use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use messenger_server::config::Config;
use messenger_server::routes::{AppState, build_router};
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
        "starting messenger-server"
    );

    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&config.database_url)
        .await?;

    let pg_store = PostgresStore::new(pool);
    let custom_store = CustomDbStore::open(&config.custom_db_path)?;
    let mirrored = MirroredStore::new(pg_store, custom_store, config.max_discrepancy_log);
    mirrored.migrate().await?;

    let app = build_router(AppState::new(mirrored));
    let listener = TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening for HTTP and WebSocket connections");

    axum::serve(listener, app).await?;
    Ok(())
}

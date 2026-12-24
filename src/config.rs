use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Runtime configuration for the messenger server, loaded from environment variables.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address and port to bind the HTTP/WebSocket server to.
    pub bind_addr: SocketAddr,
    /// PostgreSQL connection string (primary source of truth).
    pub database_url: String,
    /// File path for the mirrored `whuang602/database` (`db-engine`) store.
    pub custom_db_path: PathBuf,
    /// Maximum number of recent storage discrepancies to keep in memory.
    pub max_discrepancy_log: usize,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let bind_raw = env::var("MESSENGER_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| format!("invalid MESSENGER_BIND_ADDR '{bind_raw}': {e}"))?;

        let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgres://messenger:messenger_dev_password@localhost:5432/messenger".into()
        });

        let custom_db_path = PathBuf::from(
            env::var("CUSTOM_DB_PATH").unwrap_or_else(|_| "./messenger_custom.db".into()),
        );

        let max_discrepancy_log = env::var("MAX_DISCREPANCY_LOG")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(200);

        Ok(Self {
            bind_addr,
            database_url,
            custom_db_path,
            max_discrepancy_log,
        })
    }
}

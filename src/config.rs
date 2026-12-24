use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

use axum::http::HeaderValue;

use crate::storage::MirrorMode;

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
    /// Optional bearer token required for `/api/v1/storage/*` admin endpoints.
    pub admin_token: Option<String>,
    /// Optional comma-separated CORS allowlist; `None` permits any origin for local dev.
    pub allowed_origins: Option<Vec<String>>,
    /// Mirroring mode between PostgreSQL and `db-engine`.
    pub mirror_mode: MirrorMode,
    /// Maximum PostgreSQL pool connections.
    pub pg_max_connections: u32,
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

        let max_discrepancy_log = match env::var("MAX_DISCREPANCY_LOG") {
            Ok(raw) => {
                let trimmed = raw.trim();
                trimmed
                    .parse::<usize>()
                    .map_err(|e| format!("invalid MAX_DISCREPANCY_LOG '{trimmed}': {e}"))?
            }
            Err(_) => 200,
        };

        let admin_token = env::var("ADMIN_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let allowed_origins = match env::var("ALLOWED_ORIGINS") {
            Ok(raw) => {
                let origins: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                for origin in &origins {
                    origin
                        .parse::<HeaderValue>()
                        .map_err(|e| format!("invalid origin '{origin}' in ALLOWED_ORIGINS: {e}"))?;
                }
                if origins.is_empty() {
                    None
                } else {
                    Some(origins)
                }
            }
            Err(_) => None,
        };

        let mirror_mode = match env::var("MIRROR_MODE") {
            Ok(raw) => {
                let normalized = raw.trim().to_ascii_lowercase();
                normalized
                    .parse::<MirrorMode>()
                    .map_err(|e| format!("invalid MIRROR_MODE '{raw}': {e}"))?
            }
            Err(_) => MirrorMode::Sync,
        };

        let pg_max_connections = match env::var("PG_MAX_CONNECTIONS") {
            Ok(raw) => {
                let trimmed = raw.trim();
                let value = trimmed
                    .parse::<u32>()
                    .map_err(|e| format!("invalid PG_MAX_CONNECTIONS '{trimmed}': {e}"))?;
                if value == 0 {
                    return Err("PG_MAX_CONNECTIONS must be at least 1".into());
                }
                value
            }
            Err(_) => 16,
        };

        Ok(Self {
            bind_addr,
            database_url,
            custom_db_path,
            max_discrepancy_log,
            admin_token,
            allowed_origins,
            mirror_mode,
            pg_max_connections,
        })
    }
}

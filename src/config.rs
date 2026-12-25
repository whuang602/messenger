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
    /// Optional directory containing the built static web frontend (`web/dist`).
    /// When set, the server serves the web UI and API from a single origin.
    pub static_dir: Option<PathBuf>,
    /// When `true` and `db-engine` starts empty (e.g., after recreating or upgrading the `.db` file),
    /// backfill existing PostgreSQL rows into `db-engine` before serving traffic.
    pub backfill_custom_db_on_start: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr = resolve_bind_addr(
            env::var("MESSENGER_BIND_ADDR").ok().as_deref(),
            env::var("PORT").ok().as_deref(),
        )?;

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

        let static_dir = match env::var("STATIC_DIR") {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    let path = PathBuf::from(trimmed);
                    if !path.is_dir() {
                        return Err(format!(
                            "STATIC_DIR '{}' does not exist or is not a directory",
                            path.display()
                        ));
                    }
                    Some(path)
                }
            }
            Err(_) => None,
        };

        let backfill_custom_db_on_start = match env::var("MIRROR_BACKFILL_ON_START") {
            Ok(raw) => parse_bool_env("MIRROR_BACKFILL_ON_START", &raw)?,
            Err(_) => true,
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
            static_dir,
            backfill_custom_db_on_start,
        })
    }
}

/// Resolves the listener socket address.
///
/// Precedence: explicit `MESSENGER_BIND_ADDR` > `PORT` (`0.0.0.0:$PORT`) > `0.0.0.0:8080`.
pub fn resolve_bind_addr(
    bind_addr_env: Option<&str>,
    port_env: Option<&str>,
) -> Result<SocketAddr, String> {
    if let Some(raw) = bind_addr_env.map(str::trim).filter(|s| !s.is_empty()) {
        return raw
            .parse()
            .map_err(|e| format!("invalid MESSENGER_BIND_ADDR '{raw}': {e}"));
    }

    if let Some(raw_port) = port_env.map(str::trim).filter(|s| !s.is_empty()) {
        let port = raw_port
            .parse::<u16>()
            .map_err(|e| format!("invalid PORT '{raw_port}': {e}"))?;
        if port == 0 {
            return Err("PORT must be between 1 and 65535".into());
        }
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }

    Ok(SocketAddr::from(([0, 0, 0, 0], 8080)))
}

fn parse_bool_env(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid {name} '{other}': expected true/false/1/0"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_addr_precedence_supports_port_fallback() {
        assert_eq!(
            resolve_bind_addr(None, None).unwrap(),
            SocketAddr::from(([0, 0, 0, 0], 8080))
        );
        assert_eq!(
            resolve_bind_addr(None, Some("9090")).unwrap(),
            SocketAddr::from(([0, 0, 0, 0], 9090))
        );
        assert_eq!(
            resolve_bind_addr(Some("127.0.0.1:3000"), Some("9090")).unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 3000))
        );
        assert!(resolve_bind_addr(None, Some("0")).is_err());
        assert!(resolve_bind_addr(None, Some("not-a-port")).is_err());
    }

    #[test]
    fn bool_env_parser_validates_values() {
        assert!(parse_bool_env("FLAG", "true").unwrap());
        assert!(parse_bool_env("FLAG", "1").unwrap());
        assert!(!parse_bool_env("FLAG", "false").unwrap());
        assert!(!parse_bool_env("FLAG", "0").unwrap());
        assert!(parse_bool_env("FLAG", "maybe").is_err());
    }
}

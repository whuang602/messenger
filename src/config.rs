use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::http::HeaderValue;
use zeroize::Zeroizing;

use crate::crypto::{DataCipher, DataKeyRing};
use crate::storage::MirrorMode;

/// Default per-user message send rate limit per minute (`0` disables).
pub const DEFAULT_MAX_MESSAGES_PER_MINUTE: usize = 120;
/// Default per-user image attachment upload rate limit per minute (`0` disables).
pub const DEFAULT_MAX_ATTACHMENTS_PER_MINUTE: usize = 30;
/// Default global attachment storage quota in bytes (1 GiB; `0` disables).
pub const DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES: u64 = 1_073_741_824;
/// Default sliding idle session lifetime in days (`0` disables idle expiration).
pub const DEFAULT_SESSION_IDLE_TTL_DAYS: u64 = 7;
/// Maximum permitted sliding idle session lifetime in days (10 years).
pub const MAX_SESSION_IDLE_TTL_DAYS: u64 = 3650;

/// Runtime configuration for the messenger server, loaded from environment variables.
#[derive(Clone)]
pub struct Config {
    /// Address and port to bind the HTTP/WebSocket server to.
    pub bind_addr: SocketAddr,
    /// PostgreSQL connection string (primary source of truth).
    pub database_url: String,
    /// File path for the mirrored `whuang602/database` (`db-engine`) store.
    pub custom_db_path: PathBuf,
    /// Maximum number of recent storage discrepancies to keep in memory.
    pub max_discrepancy_log: usize,
    /// Optional bearer token required for `/api/v1/storage/*` and `/api/v1/admin/*` endpoints.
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
    /// Optional AES-256-GCM key ring (`DATA_ENCRYPTION_KEYS` or legacy `DATA_ENCRYPTION_KEY`)
    /// for encrypting message bodies and image attachments at rest in both PostgreSQL and `db-engine`.
    pub data_key_ring: Option<DataKeyRing>,
    /// Optional PEM certificate chain path (`TLS_CERT_PATH`) for native HTTPS / WSS.
    pub tls_cert_path: Option<PathBuf>,
    /// Optional PEM private key path (`TLS_KEY_PATH`) for native HTTPS / WSS.
    pub tls_key_path: Option<PathBuf>,
    /// Optional override (`SECURE_COOKIES`) for emitting `; Secure` on session cookies
    /// and expecting `https://` in same-origin CSRF checks behind a TLS-terminating proxy.
    pub secure_cookies: Option<bool>,
    /// Whether new user registration (`POST /api/v1/users/register`) is allowed.
    pub allow_registration: bool,
    /// Optional invite code required to register when `allow_registration` is `true`.
    pub registration_invite_code: Option<Zeroizing<String>>,
    /// Maximum messages a single user may send per 60-second sliding window (`0` disables).
    pub max_messages_per_minute: usize,
    /// Maximum image attachments a single user may upload per 60-second sliding window (`0` disables).
    pub max_attachments_per_minute: usize,
    /// Maximum total bytes stored across all attachments (`0` disables).
    pub max_total_attachment_bytes: u64,
    /// Sliding idle session expiry window in days (`0` disables idle expiry).
    pub session_idle_ttl_days: u64,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("database_url", &"[REDACTED]")
            .field("custom_db_path", &self.custom_db_path)
            .field("max_discrepancy_log", &self.max_discrepancy_log)
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_origins", &self.allowed_origins)
            .field("mirror_mode", &self.mirror_mode)
            .field("pg_max_connections", &self.pg_max_connections)
            .field("static_dir", &self.static_dir)
            .field(
                "backfill_custom_db_on_start",
                &self.backfill_custom_db_on_start,
            )
            .field("data_key_ring", &self.data_key_ring)
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_key_path", &self.tls_key_path)
            .field("secure_cookies", &self.secure_cookies)
            .field("allow_registration", &self.allow_registration)
            .field(
                "registration_invite_code",
                &self.registration_invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_messages_per_minute", &self.max_messages_per_minute)
            .field("max_attachments_per_minute", &self.max_attachments_per_minute)
            .field("max_total_attachment_bytes", &self.max_total_attachment_bytes)
            .field("session_idle_ttl_days", &self.session_idle_ttl_days)
            .finish()
    }
}

impl Config {
    /// Returns `true` when native TLS is enabled via `TLS_CERT_PATH` + `TLS_KEY_PATH`.
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert_path.is_some() && self.tls_key_path.is_some()
    }

    /// Returns `true` when session cookies should include `; Secure` and same-origin
    /// CSRF checks should expect `https://` (native TLS, explicit `SECURE_COOKIES=true`,
    /// or `SECURE_COOKIES` unset with an HTTPS-only `ALLOWED_ORIGINS` list).
    pub fn effective_secure_cookies(&self) -> bool {
        compute_secure_cookies(
            self.tls_enabled(),
            self.secure_cookies,
            self.allowed_origins.as_deref(),
        )
    }

    /// Returns the public registration policy string (`"disabled"`, `"invite_only"`, or `"open"`).
    pub fn registration_mode(&self) -> &'static str {
        registration_mode_str(
            self.allow_registration,
            self.registration_invite_code.is_some(),
        )
    }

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

        let max_discrepancy_log: usize = parse_env_num("MAX_DISCREPANCY_LOG", 200)?;

        let admin_token = env::var("ADMIN_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let allowed_origins = match env::var("ALLOWED_ORIGINS") {
            Ok(raw) => parse_allowed_origins(&raw)?,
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

        let pg_max_connections: u32 = parse_env_num("PG_MAX_CONNECTIONS", 16)?;
        if pg_max_connections == 0 {
            return Err("PG_MAX_CONNECTIONS must be at least 1".into());
        }

        let backfill_custom_db_on_start = match env::var("MIRROR_BACKFILL_ON_START") {
            Ok(raw) => parse_bool_env("MIRROR_BACKFILL_ON_START", &raw)?,
            Err(_) => true,
        };

        let keys_env = env::var("DATA_ENCRYPTION_KEYS").ok().map(Zeroizing::new);
        let legacy_key_env = env::var("DATA_ENCRYPTION_KEY").ok().map(Zeroizing::new);
        let data_key_ring = parse_data_key_ring_env(
            keys_env.as_deref().map(String::as_str),
            legacy_key_env.as_deref().map(String::as_str),
        )?;

        let tls_cert_path = env::var("TLS_CERT_PATH")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let tls_key_path = env::var("TLS_KEY_PATH")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        match (&tls_cert_path, &tls_key_path) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    "TLS_CERT_PATH and TLS_KEY_PATH must both be set to enable native TLS".into(),
                );
            }
            (Some(cert), Some(key)) => {
                if !cert.is_file() {
                    return Err(format!("TLS_CERT_PATH '{}' is not a readable file", cert.display()));
                }
                if !key.is_file() {
                    return Err(format!("TLS_KEY_PATH '{}' is not a readable file", key.display()));
                }
            }
            (None, None) => {}
        }

        let secure_cookies = match env::var("SECURE_COOKIES") {
            Ok(raw) if !raw.trim().is_empty() => Some(parse_bool_env("SECURE_COOKIES", &raw)?),
            _ => None,
        };

        let static_dir = match env::var("STATIC_DIR") {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(validate_static_dir(
                        trimmed,
                        &custom_db_path,
                        tls_cert_path.as_deref(),
                        tls_key_path.as_deref(),
                    )?)
                }
            }
            Err(_) => None,
        };

        let allow_registration = match env::var("ALLOW_REGISTRATION") {
            Ok(raw) => parse_bool_env("ALLOW_REGISTRATION", &raw)?,
            Err(_) => true,
        };

        let registration_invite_code = env::var("REGISTRATION_INVITE_CODE")
            .ok()
            .and_then(|raw| normalize_invite_code(Zeroizing::new(raw)));

        let max_messages_per_minute: usize =
            parse_env_num("MAX_MESSAGES_PER_MINUTE", DEFAULT_MAX_MESSAGES_PER_MINUTE)?;
        let max_attachments_per_minute: usize =
            parse_env_num("MAX_ATTACHMENTS_PER_MINUTE", DEFAULT_MAX_ATTACHMENTS_PER_MINUTE)?;
        let max_total_attachment_bytes: u64 =
            parse_env_num("MAX_TOTAL_ATTACHMENT_BYTES", DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES)?;
        let session_idle_ttl_days: u64 =
            parse_env_num("SESSION_IDLE_TTL_DAYS", DEFAULT_SESSION_IDLE_TTL_DAYS)?;
        if session_idle_ttl_days > MAX_SESSION_IDLE_TTL_DAYS {
            return Err(format!(
                "SESSION_IDLE_TTL_DAYS must be at most {MAX_SESSION_IDLE_TTL_DAYS}"
            ));
        }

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
            data_key_ring,
            tls_cert_path,
            tls_key_path,
            secure_cookies,
            allow_registration,
            registration_invite_code,
            max_messages_per_minute,
            max_attachments_per_minute,
            max_total_attachment_bytes,
            session_idle_ttl_days,
        })
    }
}

/// Parses `DATA_ENCRYPTION_KEYS` (preferred key-ring format) or legacy `DATA_ENCRYPTION_KEY`.
///
/// Fails closed if both variables are non-empty at the same time to prevent silent key-source
/// ambiguity during key rotation.
pub fn parse_data_key_ring_env(
    keys_env: Option<&str>,
    legacy_key_env: Option<&str>,
) -> Result<Option<DataKeyRing>, String> {
    let keys = keys_env.map(str::trim).filter(|s| !s.is_empty());
    let legacy = legacy_key_env.map(str::trim).filter(|s| !s.is_empty());
    match (keys, legacy) {
        (Some(_), Some(_)) => Err(
            "cannot set both DATA_ENCRYPTION_KEYS and DATA_ENCRYPTION_KEY; migrate to DATA_ENCRYPTION_KEYS=\"<new_kid>:<new_key>,v1:<old_key>\""
                .into(),
        ),
        (Some(spec), None) => DataKeyRing::from_env_spec(spec).map(Some),
        (None, Some(raw)) => DataCipher::from_encoded(raw)
            .map(DataKeyRing::from_legacy_cipher)
            .map(Some),
        (None, None) => Ok(None),
    }
}

/// Strictly validates and normalizes a single HTTP(S) origin (`scheme://host[:port]`).
///
/// Rejects wildcards (`*`), `"null"`, non-`http`/`https` schemes, userinfo (`@`),
/// paths or trailing slashes (`/`), query strings (`?`), fragments (`#`), invalid
/// hosts or ports, whitespace, and control characters. Lowercases scheme and host.
pub fn parse_and_normalize_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("origin must not be empty".into());
    }
    if trimmed == "*" {
        return Err("wildcard '*' is not allowed in ALLOWED_ORIGINS".into());
    }
    if trimmed.eq_ignore_ascii_case("null") {
        return Err("'null' is not allowed in ALLOWED_ORIGINS".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid origin '{trimmed}': must not contain whitespace or control characters"
        ));
    }

    let Some((scheme, authority)) = trimmed.split_once("://") else {
        return Err(format!(
            "invalid origin '{trimmed}': must start with http:// or https://"
        ));
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(format!(
            "invalid origin '{trimmed}': scheme must be http or https"
        ));
    }
    if authority.is_empty() {
        return Err(format!("invalid origin '{trimmed}': missing host"));
    }
    if authority.contains('@') {
        return Err(format!(
            "invalid origin '{trimmed}': must not contain userinfo"
        ));
    }
    if authority.contains('/') || authority.contains('\\') {
        return Err(format!(
            "invalid origin '{trimmed}': must not contain a path or trailing slash"
        ));
    }
    if authority.contains('?') {
        return Err(format!(
            "invalid origin '{trimmed}': must not contain a query string"
        ));
    }
    if authority.contains('#') {
        return Err(format!(
            "invalid origin '{trimmed}': must not contain a fragment"
        ));
    }
    if authority.contains('*') {
        return Err(format!(
            "invalid origin '{trimmed}': wildcard '*' is not allowed"
        ));
    }

    let (host_lower, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!(
                "invalid origin '{trimmed}': unclosed IPv6 bracket"
            ));
        };
        let ipv6_str = &after_open[..close_idx];
        ipv6_str
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| format!("invalid origin '{trimmed}': invalid IPv6 address"))?;
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            Some(parse_origin_port(trimmed, port_str)?)
        } else {
            return Err(format!(
                "invalid origin '{trimmed}': unexpected characters after IPv6 address"
            ));
        };
        (format!("[{}]", ipv6_str.to_ascii_lowercase()), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(format!(
                "invalid origin '{trimmed}': invalid bracket in host"
            ));
        }
        let (host, port) = match authority.split_once(':') {
            Some((h, port_str)) => {
                if port_str.contains(':') {
                    return Err(format!(
                        "invalid origin '{trimmed}': IPv6 hosts must be enclosed in brackets"
                    ));
                }
                (h, Some(parse_origin_port(trimmed, port_str)?))
            }
            None => (authority, None),
        };
        let host_lower = validate_origin_host(trimmed, host)?;
        (host_lower, port)
    };

    let port_opt = match (scheme_lower.as_str(), port_opt) {
        ("http", Some(80)) | ("https", Some(443)) => None,
        (_, other) => other,
    };

    let normalized = match port_opt {
        Some(port) => format!("{scheme_lower}://{host_lower}:{port}"),
        None => format!("{scheme_lower}://{host_lower}"),
    };
    normalized
        .parse::<HeaderValue>()
        .map_err(|e| format!("invalid origin '{trimmed}': {e}"))?;
    Ok(normalized)
}

fn parse_origin_port(origin: &str, port_str: &str) -> Result<u16, String> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid origin '{origin}': invalid port '{port_str}'"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid origin '{origin}': invalid port '{port_str}'"))?;
    if port == 0 {
        return Err(format!("invalid origin '{origin}': port must be 1..=65535"));
    }
    Ok(port)
}

fn validate_origin_host(origin: &str, host: &str) -> Result<String, String> {
    if host.is_empty() || host.len() > 253 {
        return Err(format!("invalid origin '{origin}': invalid host"));
    }
    let lower = host.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') {
        return Err(format!("invalid origin '{origin}': invalid host '{host}'"));
    }
    if lower
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.')
    {
        lower
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| format!("invalid origin '{origin}': invalid IPv4 address '{host}'"))?;
        return Ok(lower);
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("invalid origin '{origin}': invalid host '{host}'"));
        }
    }
    Ok(lower)
}

/// Parses and validates a comma-separated `ALLOWED_ORIGINS` string.
pub fn parse_allowed_origins(raw: &str) -> Result<Option<Vec<String>>, String> {
    let mut origins = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let normalized = parse_and_normalize_origin(entry)
            .map_err(|e| format!("invalid ALLOWED_ORIGINS entry: {e}"))?;
        if !origins.contains(&normalized) {
            origins.push(normalized);
        }
    }
    if origins.is_empty() {
        Ok(None)
    } else {
        Ok(Some(origins))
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

/// Validates and canonicalizes `STATIC_DIR`.
///
/// Requires that the directory exists, contains a regular `index.html` strictly
/// inside the canonical directory, and does not enclose `custom_db_path`,
/// `tls_cert_path`, or `tls_key_path`.
pub fn validate_static_dir(
    raw: &str,
    custom_db_path: &Path,
    tls_cert_path: Option<&Path>,
    tls_key_path: Option<&Path>,
) -> Result<PathBuf, String> {
    let raw_path = Path::new(raw);
    let canonical_dir = std::fs::canonicalize(raw_path).map_err(|e| {
        format!(
            "STATIC_DIR '{}' does not exist or cannot be resolved: {e}",
            raw_path.display()
        )
    })?;
    if !canonical_dir.is_dir() {
        return Err(format!(
            "STATIC_DIR '{}' is not a directory",
            canonical_dir.display()
        ));
    }

    let index_candidate = canonical_dir.join("index.html");
    let canonical_index = std::fs::canonicalize(&index_candidate).map_err(|e| {
        format!(
            "STATIC_DIR '{}' must contain index.html: {e}",
            canonical_dir.display()
        )
    })?;
    if !canonical_index.starts_with(&canonical_dir) {
        return Err(format!(
            "STATIC_DIR '{}' index.html must reside inside STATIC_DIR",
            canonical_dir.display()
        ));
    }
    if !canonical_index.is_file() {
        return Err(format!(
            "STATIC_DIR '{}' index.html must be a regular file",
            canonical_dir.display()
        ));
    }

    reject_path_inside_dir("CUSTOM_DB_PATH", custom_db_path, &canonical_dir)?;
    if let Some(cert_path) = tls_cert_path {
        reject_path_inside_dir("TLS_CERT_PATH", cert_path, &canonical_dir)?;
    }
    if let Some(key_path) = tls_key_path {
        reject_path_inside_dir("TLS_KEY_PATH", key_path, &canonical_dir)?;
    }

    Ok(canonical_dir)
}

pub(crate) fn compute_secure_cookies(
    tls_enabled: bool,
    secure_cookies_override: Option<bool>,
    allowed_origins: Option<&[String]>,
) -> bool {
    tls_enabled
        || secure_cookies_override == Some(true)
        || (secure_cookies_override.is_none()
            && allowed_origins.is_some_and(|origins| {
                !origins.is_empty() && origins.iter().all(|o| o.starts_with("https://"))
            }))
}

pub(crate) fn registration_mode_str(allow_registration: bool, has_invite_code: bool) -> &'static str {
    if !allow_registration {
        "disabled"
    } else if has_invite_code {
        "invite_only"
    } else {
        "open"
    }
}

pub(crate) fn normalize_invite_code(raw: Zeroizing<String>) -> Option<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.len() == raw.len() {
        Some(raw)
    } else {
        Some(Zeroizing::new(trimmed.to_string()))
    }
}

fn parse_env_num<T>(name: &str, default: T) -> Result<T, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env::var(name) {
        Ok(raw) => {
            let trimmed = raw.trim();
            trimmed
                .parse::<T>()
                .map_err(|e| format!("invalid {name} '{trimmed}': {e}"))
        }
        Err(_) => Ok(default),
    }
}

fn reject_path_inside_dir(label: &str, path: &Path, dir: &Path) -> Result<(), String> {
    if let Ok(resolved) = resolve_path_for_containment(path)
        && resolved.starts_with(dir)
    {
        return Err(format!(
            "{label} '{}' must not reside inside STATIC_DIR '{}'",
            path.display(),
            dir.display()
        ));
    }
    Ok(())
}

fn resolve_path_for_containment(path: &Path) -> std::io::Result<PathBuf> {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Ok(canonical);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        match existing.parent() {
            Some(parent) => existing = parent,
            None => break,
        }
    }
    let mut resolved = std::fs::canonicalize(existing)?;
    for comp in tail.into_iter().rev() {
        resolved.push(comp);
    }
    Ok(resolved)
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

    #[test]
    fn validate_static_dir_requires_index_and_blocks_sensitive_overlap() {
        let base = tempfile::tempdir().unwrap();
        let static_dir = base.path().join("dist");
        std::fs::create_dir(&static_dir).unwrap();
        let outside_db = base.path().join("messenger_custom.db");
        let outside_cert = base.path().join("cert.pem");
        let outside_key = base.path().join("key.pem");

        // Missing index.html -> rejected.
        assert!(validate_static_dir(static_dir.to_str().unwrap(), &outside_db, None, None).is_err());

        std::fs::write(static_dir.join("index.html"), "<html></html>").unwrap();

        // Valid static dir with DB and TLS files outside -> accepted and canonicalized.
        let canonical = validate_static_dir(
            static_dir.to_str().unwrap(),
            &outside_db,
            Some(&outside_cert),
            Some(&outside_key),
        )
        .unwrap();
        assert_eq!(canonical, std::fs::canonicalize(&static_dir).unwrap());

        // DB inside STATIC_DIR (even before file creation) -> rejected.
        let inside_db = static_dir.join("messenger_custom.db");
        assert!(validate_static_dir(static_dir.to_str().unwrap(), &inside_db, None, None).is_err());

        let nested_db = static_dir.join("sub").join("messenger_custom.db");
        assert!(validate_static_dir(static_dir.to_str().unwrap(), &nested_db, None, None).is_err());

        // TLS cert or key inside STATIC_DIR -> rejected.
        let inside_cert = static_dir.join("cert.pem");
        assert!(
            validate_static_dir(
                static_dir.to_str().unwrap(),
                &outside_db,
                Some(&inside_cert),
                Some(&outside_key),
            )
            .is_err()
        );
        let inside_key = static_dir.join("key.pem");
        assert!(
            validate_static_dir(
                static_dir.to_str().unwrap(),
                &outside_db,
                Some(&outside_cert),
                Some(&inside_key),
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn validate_static_dir_rejects_escaped_index_symlink() {
        let base = tempfile::tempdir().unwrap();
        let static_dir = base.path().join("dist");
        std::fs::create_dir(&static_dir).unwrap();
        let outside_secret = base.path().join("secret.html");
        std::fs::write(&outside_secret, "secret").unwrap();
        std::os::unix::fs::symlink(&outside_secret, static_dir.join("index.html")).unwrap();

        let outside_db = base.path().join("messenger_custom.db");
        assert!(validate_static_dir(static_dir.to_str().unwrap(), &outside_db, None, None).is_err());
    }

    #[test]
    fn config_debug_redacts_secrets() {
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ring = DataKeyRing::from_env_spec(&format!("k2:{hex_key}")).unwrap();
        let cfg = Config {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            database_url: "postgres://user:super-secret-db-pass@localhost:5432/db".into(),
            custom_db_path: PathBuf::from("./test.db"),
            max_discrepancy_log: 200,
            admin_token: Some("super-secret-admin-tok".into()),
            allowed_origins: None,
            mirror_mode: MirrorMode::Sync,
            pg_max_connections: 16,
            static_dir: None,
            backfill_custom_db_on_start: true,
            data_key_ring: Some(ring),
            tls_cert_path: None,
            tls_key_path: None,
            secure_cookies: Some(true),
            allow_registration: true,
            registration_invite_code: Some(Zeroizing::new("super-secret-invite-code".into())),
            max_messages_per_minute: DEFAULT_MAX_MESSAGES_PER_MINUTE,
            max_attachments_per_minute: DEFAULT_MAX_ATTACHMENTS_PER_MINUTE,
            max_total_attachment_bytes: DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES,
            session_idle_ttl_days: DEFAULT_SESSION_IDLE_TTL_DAYS,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-db-pass"));
        assert!(!dbg.contains("super-secret-admin-tok"));
        assert!(!dbg.contains("super-secret-invite-code"));
        assert!(!dbg.contains(hex_key));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("k2"));
        assert!(dbg.contains("secure_cookies: Some(true)"));
    }

    #[test]
    fn parse_allowed_origins_validates_and_normalizes_strictly() {
        assert_eq!(
            parse_allowed_origins("HTTPS://App.Example.COM, http://localhost:5173, http://[::1]:8080, https://[2001:DB8::1]")
                .unwrap(),
            Some(vec![
                "https://app.example.com".to_string(),
                "http://localhost:5173".to_string(),
                "http://[::1]:8080".to_string(),
                "https://[2001:db8::1]".to_string(),
            ])
        );
        assert_eq!(parse_allowed_origins("  ,  ").unwrap(), None);

        // Default ports (:80 for http, :443 for https) are stripped; non-default ports are preserved.
        assert_eq!(
            parse_and_normalize_origin("https://chat.domain.com:443").unwrap(),
            "https://chat.domain.com"
        );
        assert_eq!(
            parse_and_normalize_origin("http://app.example:80").unwrap(),
            "http://app.example"
        );
        assert_eq!(
            parse_and_normalize_origin("https://[2001:DB8::1]:443").unwrap(),
            "https://[2001:db8::1]"
        );
        assert_eq!(
            parse_and_normalize_origin("http://[::1]:80").unwrap(),
            "http://[::1]"
        );
        assert_eq!(
            parse_and_normalize_origin("https://chat.domain.com:80").unwrap(),
            "https://chat.domain.com:80"
        );
        assert_eq!(
            parse_and_normalize_origin("http://app.example:443").unwrap(),
            "http://app.example:443"
        );
        assert_eq!(
            parse_allowed_origins("https://chat.domain.com:443, https://chat.domain.com, http://app.example:80")
                .unwrap(),
            Some(vec![
                "https://chat.domain.com".to_string(),
                "http://app.example".to_string(),
            ])
        );

        for invalid in [
            "*",
            "https://a.example,*",
            "null",
            "NULL",
            "https://app.example/",
            "https://app.example/path",
            "https://app.example?q=1",
            "https://app.example#frag",
            "https://user:pass@app.example",
            "https://user@app.example",
            "ftp://app.example",
            "https://*.example.com",
            "https://app.example:0",
            "https://app.example:080",
            "https://app.example:70000",
            "https://app.example:",
            "https://999.999.999.999",
            "https://[::1",
            "https://::1",
            "https://-bad.example",
            "https://bad-.example",
            "https://a..b.example",
            "app.example",
        ] {
            assert!(
                parse_allowed_origins(invalid).is_err(),
                "expected invalid ALLOWED_ORIGINS '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn effective_secure_cookies_follows_tls_override_and_https_origins() {
        let base = Config {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            database_url: "postgres://localhost/db".into(),
            custom_db_path: PathBuf::from("./test.db"),
            max_discrepancy_log: 200,
            admin_token: None,
            allowed_origins: None,
            mirror_mode: MirrorMode::Sync,
            pg_max_connections: 16,
            static_dir: None,
            backfill_custom_db_on_start: true,
            data_key_ring: None,
            tls_cert_path: None,
            tls_key_path: None,
            secure_cookies: None,
            allow_registration: true,
            registration_invite_code: None,
            max_messages_per_minute: DEFAULT_MAX_MESSAGES_PER_MINUTE,
            max_attachments_per_minute: DEFAULT_MAX_ATTACHMENTS_PER_MINUTE,
            max_total_attachment_bytes: DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES,
            session_idle_ttl_days: DEFAULT_SESSION_IDLE_TTL_DAYS,
        };
        assert!(!base.effective_secure_cookies());

        let mut https_only = base.clone();
        https_only.allowed_origins = Some(vec!["https://app.example".into()]);
        assert!(https_only.effective_secure_cookies());

        let mut mixed = base.clone();
        mixed.allowed_origins = Some(vec![
            "https://app.example".into(),
            "http://localhost:5173".into(),
        ]);
        assert!(!mixed.effective_secure_cookies());

        let mut explicit_false = https_only.clone();
        explicit_false.secure_cookies = Some(false);
        assert!(!explicit_false.effective_secure_cookies());

        let mut explicit_true = base.clone();
        explicit_true.secure_cookies = Some(true);
        assert!(explicit_true.effective_secure_cookies());

        let mut native_tls = explicit_false.clone();
        native_tls.tls_cert_path = Some(PathBuf::from("cert.pem"));
        native_tls.tls_key_path = Some(PathBuf::from("key.pem"));
        assert!(native_tls.effective_secure_cookies());
    }

    #[test]
    fn parse_data_key_ring_env_handles_keyring_legacy_and_conflict() {
        let k1 = "1111111111111111111111111111111111111111111111111111111111111111";
        let k2 = "2222222222222222222222222222222222222222222222222222222222222222";

        // Both unset or blank -> None
        assert!(parse_data_key_ring_env(None, None).unwrap().is_none());
        assert!(parse_data_key_ring_env(Some("  "), Some("")).unwrap().is_none());

        // Legacy DATA_ENCRYPTION_KEY -> single-entry ring with active_kid = "v1"
        let legacy = parse_data_key_ring_env(None, Some(k1)).unwrap().unwrap();
        assert_eq!(legacy.active_kid(), crate::crypto::LEGACY_KEY_ID);
        assert_eq!(legacy.key_ids(), vec!["v1"]);

        // DATA_ENCRYPTION_KEYS -> multi-key ring with first entry active
        let ring = parse_data_key_ring_env(Some(&format!("k2:{k2},v1:{k1}")), None)
            .unwrap()
            .unwrap();
        assert_eq!(ring.active_kid(), "k2");
        assert_eq!(ring.key_ids(), vec!["k2", "v1"]);

        // Setting BOTH simultaneously fails closed
        let err = parse_data_key_ring_env(Some(&format!("k2:{k2}")), Some(k1)).unwrap_err();
        assert!(err.contains("DATA_ENCRYPTION_KEYS"));
        assert!(err.contains("DATA_ENCRYPTION_KEY"));
    }
}

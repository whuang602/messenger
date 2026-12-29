use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, Method};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{
    DEFAULT_MAX_ATTACHMENTS_PER_MINUTE, DEFAULT_MAX_MESSAGES_PER_MINUTE,
    DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES,
};
use crate::crypto;
use crate::error::AppError;
use crate::hub::ConnectionHub;
use crate::models::{Session, User, utc_now_micros};
use crate::storage::mirrored::MirroredStore;

use super::rate_limit::{LoginRateLimiter, RegistrationRateLimiter};

/// Maximum concurrent Argon2id registration hashing jobs (isolated from login permits).
const ARGON2_REGISTER_CONCURRENCY: usize = 4;
/// Maximum concurrent Argon2id login verification jobs.
const ARGON2_LOGIN_CONCURRENCY: usize = 8;
const ARGON2_PERMIT_WAIT: Duration = Duration::from_secs(2);
/// Single-use WebSocket ticket lifetime and capacities.
pub(super) const WS_TICKET_TTL: Duration = Duration::from_secs(30);
const WS_TICKET_MAP_CAP: usize = 10_000;
const MAX_WS_TICKETS_PER_USER: usize = 16;

/// Cookie name used for browser `HttpOnly; SameSite=Strict` session authentication.
pub const SESSION_COOKIE_NAME: &str = "messenger_session";
/// Request header opting a login/register/change-password call into cookie-only mode
/// (omitting `token` from the JSON response body while setting `Set-Cookie`).
pub const HEADER_X_AUTH_MODE: HeaderName = HeaderName::from_static("x-auth-mode");
const HEADER_SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
/// Minimum elapsed time before persisting another `last_seen_at` touch to Postgres + `db-engine`.
pub const DEFAULT_SESSION_TOUCH_INTERVAL: time::Duration = time::Duration::minutes(5);

/// Maximum accepted byte length for bearer tokens, session cookies, and WS tickets.
const MAX_AUTH_TOKEN_BYTES: usize = 256;

struct WsTicketEntry {
    user: User,
    token_hash: String,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct AppState {
    pub store: MirroredStore,
    pub hub: ConnectionHub,
    pub admin_token: Option<String>,
    pub tls_enabled: bool,
    pub secure_cookies: bool,
    secure_cookies_override: Option<bool>,
    pub allow_registration: bool,
    pub registration_invite_code: Option<Zeroizing<String>>,
    pub max_messages_per_minute: usize,
    pub max_attachments_per_minute: usize,
    pub max_total_attachment_bytes: u64,
    pub session_idle_ttl_days: u64,
    session_idle_ttl_override: Option<time::Duration>,
    pub session_touch_interval: time::Duration,
    pub allowed_origins: Option<Vec<String>>,
    argon2_register_permits: Arc<Semaphore>,
    argon2_login_permits: Arc<Semaphore>,
    pub(super) login_limiter: Arc<Mutex<LoginRateLimiter>>,
    pub(super) registration_limiter: Arc<Mutex<RegistrationRateLimiter>>,
    pub(super) group_creations: Arc<Mutex<HashMap<Uuid, Vec<Instant>>>>,
    pub(super) message_rate_limits: Arc<Mutex<HashMap<Uuid, Vec<Instant>>>>,
    pub(super) attachment_rate_limits: Arc<Mutex<HashMap<Uuid, Vec<Instant>>>>,
    ws_tickets: Arc<Mutex<HashMap<String, WsTicketEntry>>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("store", &self.store)
            .field("hub", &self.hub)
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_enabled", &self.tls_enabled)
            .field("secure_cookies", &self.secure_cookies)
            .field("allow_registration", &self.allow_registration)
            .field(
                "registration_invite_code",
                &self.registration_invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_messages_per_minute", &self.max_messages_per_minute)
            .field(
                "max_attachments_per_minute",
                &self.max_attachments_per_minute,
            )
            .field(
                "max_total_attachment_bytes",
                &self.max_total_attachment_bytes,
            )
            .field("session_idle_ttl_days", &self.session_idle_ttl_days)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

impl AppState {
    pub fn new(store: MirroredStore) -> Self {
        Self::with_admin_token(store, None)
    }

    pub fn with_admin_token(store: MirroredStore, admin_token: Option<String>) -> Self {
        let session_idle_ttl_days = store
            .session_idle_ttl_days()
            .min(crate::config::MAX_SESSION_IDLE_TTL_DAYS);
        Self {
            store,
            hub: ConnectionHub::new(),
            admin_token: admin_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            tls_enabled: false,
            secure_cookies: false,
            secure_cookies_override: None,
            allow_registration: true,
            registration_invite_code: None,
            max_messages_per_minute: DEFAULT_MAX_MESSAGES_PER_MINUTE,
            max_attachments_per_minute: DEFAULT_MAX_ATTACHMENTS_PER_MINUTE,
            max_total_attachment_bytes: DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES,
            session_idle_ttl_days,
            session_idle_ttl_override: None,
            session_touch_interval: DEFAULT_SESSION_TOUCH_INTERVAL,
            allowed_origins: None,
            argon2_register_permits: Arc::new(Semaphore::new(ARGON2_REGISTER_CONCURRENCY)),
            argon2_login_permits: Arc::new(Semaphore::new(ARGON2_LOGIN_CONCURRENCY)),
            login_limiter: Arc::new(Mutex::new(LoginRateLimiter::default())),
            registration_limiter: Arc::new(Mutex::new(RegistrationRateLimiter::default())),
            group_creations: Arc::new(Mutex::new(HashMap::new())),
            message_rate_limits: Arc::new(Mutex::new(HashMap::new())),
            attachment_rate_limits: Arc::new(Mutex::new(HashMap::new())),
            ws_tickets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn recompute_secure_cookies(&mut self) {
        self.secure_cookies = self.tls_enabled
            || self.secure_cookies_override == Some(true)
            || (self.secure_cookies_override.is_none()
                && self.allowed_origins.as_ref().is_some_and(|origins| {
                    !origins.is_empty() && origins.iter().all(|o| o.starts_with("https://"))
                }));
    }

    pub fn with_tls_enabled(mut self, enabled: bool) -> Self {
        self.tls_enabled = enabled;
        self.recompute_secure_cookies();
        self
    }

    pub fn with_secure_cookies(mut self, enabled: bool) -> Self {
        self.secure_cookies_override = Some(enabled);
        self.recompute_secure_cookies();
        self
    }

    pub fn with_allow_registration(mut self, allow: bool) -> Self {
        self.allow_registration = allow;
        self
    }

    pub fn with_registration_invite_code(
        mut self,
        invite_code: Option<Zeroizing<String>>,
    ) -> Self {
        self.registration_invite_code = invite_code.and_then(|code| {
            let trimmed = code.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() == code.len() {
                Some(code)
            } else {
                Some(Zeroizing::new(trimmed.to_string()))
            }
        });
        self
    }

    pub fn with_max_messages_per_minute(mut self, max_per_minute: usize) -> Self {
        self.max_messages_per_minute = max_per_minute;
        self
    }

    pub fn with_max_attachments_per_minute(mut self, max_per_minute: usize) -> Self {
        self.max_attachments_per_minute = max_per_minute;
        self
    }

    pub fn with_max_total_attachment_bytes(mut self, max_bytes: u64) -> Self {
        self.max_total_attachment_bytes = max_bytes;
        self
    }

    pub fn with_session_idle_ttl_days(mut self, days: u64) -> Self {
        self.session_idle_ttl_days = days.min(crate::config::MAX_SESSION_IDLE_TTL_DAYS);
        self.session_idle_ttl_override = None;
        self
    }

    pub fn with_session_idle_ttl(mut self, ttl: time::Duration) -> Self {
        let max_ttl = time::Duration::days(crate::config::MAX_SESSION_IDLE_TTL_DAYS as i64);
        self.session_idle_ttl_override = if ttl.is_positive() {
            Some(ttl.min(max_ttl))
        } else {
            Some(time::Duration::ZERO)
        };
        self
    }

    pub fn with_session_touch_interval(mut self, interval: time::Duration) -> Self {
        self.session_touch_interval = interval;
        self
    }

    pub fn with_allowed_origins(mut self, origins: Option<Vec<String>>) -> Self {
        let normalized = origins.map(|list| {
            list.into_iter()
                .filter_map(|o| crate::config::parse_and_normalize_origin(&o).ok())
                .collect::<Vec<_>>()
        });
        self.allowed_origins = normalized.filter(|v| !v.is_empty());
        self.recompute_secure_cookies();
        self
    }

    pub fn registration_mode(&self) -> &'static str {
        if !self.allow_registration {
            "disabled"
        } else if self.registration_invite_code.is_some() {
            "invite_only"
        } else {
            "open"
        }
    }

    fn effective_session_idle_ttl(&self) -> Option<time::Duration> {
        if let Some(ttl) = self.session_idle_ttl_override {
            return ttl.is_positive().then_some(ttl);
        }
        let idle_days = self
            .session_idle_ttl_days
            .min(crate::config::MAX_SESSION_IDLE_TTL_DAYS);
        if idle_days > 0 {
            Some(time::Duration::days(idle_days as i64))
        } else {
            None
        }
    }

    /// Returns the idle cutoff timestamp (`now - idle_ttl`), or `None` if idle expiry is disabled.
    pub fn session_idle_cutoff(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        let delta = self.effective_session_idle_ttl()?;
        now.checked_sub(delta)
    }

    /// Returns the effective expiration deadline (`min(expires_at, last_seen_at + idle_ttl)`).
    pub fn session_effective_expires_at(
        &self,
        absolute_expires_at: Option<OffsetDateTime>,
        last_seen_at: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        let abs = absolute_expires_at?;
        if let Some(delta) = self.effective_session_idle_ttl() {
            let effective = match last_seen_at.checked_add(delta) {
                Some(idle) => abs.min(idle),
                None => abs,
            };
            Some(effective)
        } else {
            Some(abs)
        }
    }

    /// Returns `true` if `session` has passed either its absolute `expires_at`
    /// ceiling or its sliding idle TTL (`SESSION_IDLE_TTL_DAYS`).
    pub fn session_is_expired(&self, session: &Session, now: OffsetDateTime) -> bool {
        match self.session_effective_expires_at(session.expires_at, session.last_seen_at) {
            Some(effective) => effective <= now,
            None => true,
        }
    }

    /// Persists a throttled `last_seen_at` bump through `MirroredStore` when at least
    /// `session_touch_interval` has elapsed since `last_seen_at`.
    ///
    /// Returns `Some(now)` when the session row was advanced, or `None` if throttled,
    /// missing/already newer, or if persisting the update failed.
    pub(super) async fn maybe_touch_session(
        &self,
        user_id: Uuid,
        token_hash: &str,
        last_seen_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        if now - last_seen_at >= self.session_touch_interval {
            match self.store.touch_session(user_id, token_hash, now).await {
                Ok(true) => return Some(now),
                Ok(false) => return None,
                Err(err) => {
                    tracing::warn!(
                        user_id = %user_id,
                        error = %err,
                        "failed to persist session last_seen_at touch"
                    );
                    return None;
                }
            }
        }
        None
    }

    /// Validates a raw session token against its SHA-256 hash stored in `sessions`,
    /// failing closed when absolute or idle expiration has elapsed, throttling
    /// `last_seen_at` updates, and returning
    /// `(User, session_id, token_hash, absolute_expires_at, last_seen_at)`.
    pub async fn authenticate_session(
        &self,
        raw_token: &str,
    ) -> Result<(User, Uuid, String, Option<OffsetDateTime>, OffsetDateTime), AppError> {
        let token_hash = crypto::hash_session_token(raw_token);
        let mut session = self
            .store
            .get_session(&token_hash)
            .await?
            .ok_or_else(|| AppError::Unauthorized("invalid or expired token".into()))?;

        let now = utc_now_micros();
        if self.session_is_expired(&session, now) {
            let _ = self
                .store
                .delete_session(session.user_id, &token_hash)
                .await;
            self.hub.disconnect_session(session.user_id, &token_hash);
            self.prune_ws_tickets_for_session(&token_hash);
            return Err(AppError::Unauthorized("invalid or expired token".into()));
        }

        let user = self
            .store
            .get_user_by_id(session.user_id)
            .await?
            .ok_or_else(|| AppError::Unauthorized("session user not found".into()))?;

        if let Some(new_last_seen) = self
            .maybe_touch_session(session.user_id, &session.token, session.last_seen_at, now)
            .await
        {
            session.last_seen_at = new_last_seen;
        }

        Ok((
            user,
            session.id,
            token_hash,
            session.expires_at,
            session.last_seen_at,
        ))
    }

    pub async fn authenticate_token(&self, token: &str) -> Result<User, AppError> {
        self.authenticate_session(token)
            .await
            .map(|(user, _, _, _, _)| user)
    }

    /// Removes any unconsumed single-use WebSocket tickets bound to `token_hash`.
    pub fn prune_ws_tickets_for_session(&self, token_hash: &str) {
        let mut guard = self
            .ws_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| entry.token_hash != token_hash);
    }

    /// Removes any unconsumed single-use WebSocket tickets for `user_id`
    /// (optionally keeping tickets bound to `except_token_hash`).
    pub fn prune_ws_tickets_for_user(
        &self,
        user_id: Uuid,
        except_token_hash: Option<&str>,
    ) {
        let mut guard = self
            .ws_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| {
            if entry.user.id != user_id {
                return true;
            }
            except_token_hash.is_some_and(|keep| entry.token_hash == keep)
        });
    }

    /// Issues a short-lived (30s), single-use WebSocket ticket bound to an active session
    /// so browser clients never place long-lived bearer tokens in WebSocket URL query strings.
    pub fn issue_ws_ticket(&self, user: User, token_hash: String) -> String {
        let raw_ticket = crypto::generate_session_token();
        let ticket_hash = crypto::hash_session_token(&raw_ticket);
        let now = Instant::now();
        let user_id = user.id;

        let mut guard = self
            .ws_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| entry.expires_at > now);

        // Enforce per-user ticket quota so one user cannot evict other users' tickets.
        loop {
            let user_ticket_count = guard.values().filter(|e| e.user.id == user_id).count();
            if user_ticket_count < MAX_WS_TICKETS_PER_USER {
                break;
            }
            let Some(oldest_user_key) = guard
                .iter()
                .filter(|(_, e)| e.user.id == user_id)
                .min_by_key(|(_, e)| e.expires_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.remove(&oldest_user_key);
        }

        if guard.len() >= WS_TICKET_MAP_CAP {
            // Evict oldest entry if global cap is reached.
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, e)| e.expires_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            ticket_hash,
            WsTicketEntry {
                user,
                token_hash,
                expires_at: now + WS_TICKET_TTL,
            },
        );
        raw_ticket
    }

    /// Atomically consumes a single-use WebSocket ticket and re-checks that its backing
    /// session has not been revoked or expired (including idle expiration), returning
    /// `(User, token_hash, absolute_expires_at, last_seen_at)`.
    pub async fn consume_ws_ticket(
        &self,
        raw_ticket: &str,
    ) -> Result<(User, String, Option<OffsetDateTime>, OffsetDateTime), AppError> {
        if raw_ticket.is_empty()
            || raw_ticket.len() > MAX_AUTH_TOKEN_BYTES
            || raw_ticket
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(AppError::Unauthorized(
                "invalid or expired websocket ticket".into(),
            ));
        }

        let ticket_hash = crypto::hash_session_token(raw_ticket);
        let now_inst = Instant::now();

        let entry = {
            let mut guard = self
                .ws_tickets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, e| e.expires_at > now_inst);
            guard.remove(&ticket_hash)
        }
        .ok_or_else(|| AppError::Unauthorized("invalid or expired websocket ticket".into()))?;

        if entry.expires_at <= now_inst {
            return Err(AppError::Unauthorized(
                "invalid or expired websocket ticket".into(),
            ));
        }

        // Verify the backing session was not revoked or expired since the ticket was minted.
        let mut session = self
            .store
            .get_session(&entry.token_hash)
            .await?
            .ok_or_else(|| AppError::Unauthorized("invalid or expired token".into()))?;

        let now = utc_now_micros();
        if self.session_is_expired(&session, now) {
            let _ = self
                .store
                .delete_session(session.user_id, &entry.token_hash)
                .await;
            self.hub
                .disconnect_session(session.user_id, &entry.token_hash);
            self.prune_ws_tickets_for_session(&entry.token_hash);
            return Err(AppError::Unauthorized("invalid or expired token".into()));
        }

        if let Some(new_last_seen) = self
            .maybe_touch_session(session.user_id, &session.token, session.last_seen_at, now)
            .await
        {
            session.last_seen_at = new_last_seen;
        }

        Ok((
            entry.user,
            entry.token_hash,
            session.expires_at,
            session.last_seen_at,
        ))
    }

    async fn acquire_argon2_permit(
        semaphore: &Arc<Semaphore>,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AppError> {
        tokio::time::timeout(ARGON2_PERMIT_WAIT, Arc::clone(semaphore).acquire_owned())
            .await
            .map_err(|_| {
                AppError::ServiceUnavailable(
                    "authentication service is busy; please retry shortly".into(),
                )
            })?
            .map_err(|_| AppError::Internal("argon2 concurrency limiter closed".into()))
    }

    pub(super) async fn acquire_argon2_register_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AppError> {
        Self::acquire_argon2_permit(&self.argon2_register_permits).await
    }

    pub(super) async fn acquire_argon2_login_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AppError> {
        Self::acquire_argon2_permit(&self.argon2_login_permits).await
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

pub(super) fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let expected_digest: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
    let provided_digest: [u8; 32] = Sha256::digest(provided.as_bytes()).into();
    constant_time_eq(&expected_digest, &provided_digest)
}

// ---- Auth Extractors & Cookie CSRF Defense ----

pub struct AuthContext {
    pub user: User,
    pub session_id: Uuid,
    pub token_hash: String,
    pub via_cookie: bool,
}

impl std::fmt::Debug for AuthContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthContext")
            .field("user", &self.user)
            .field("session_id", &self.session_id)
            .field("token_hash", &"[REDACTED]")
            .field("via_cookie", &self.via_cookie)
            .finish()
    }
}

/// Strictly parses an `Authorization: Bearer <token>` header.
///
/// Returns `Ok(None)` only when no `Authorization` header is present at all.
/// Fails closed with `401 Unauthorized` on duplicate `Authorization` headers,
/// non-UTF8 bytes, non-`Bearer ` schemes, whitespace/control chars in the token,
/// empty tokens, or tokens exceeding 256 bytes so callers never fall back to
/// cookies or query tickets when `Authorization` was supplied.
pub fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AppError::Unauthorized(
            "duplicate Authorization header".into(),
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| AppError::Unauthorized("invalid Authorization header".into()))?;
    let (scheme, token) = raw
        .split_once(' ')
        .ok_or_else(|| AppError::Unauthorized("invalid Authorization header".into()))?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AppError::Unauthorized(
            "invalid Authorization header".into(),
        ));
    }
    if token.is_empty()
        || token.len() > MAX_AUTH_TOKEN_BYTES
        || token.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::Unauthorized(
            "invalid Authorization header".into(),
        ));
    }
    Ok(Some(token.to_string()))
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &bytes[start..end]
}

/// Strictly extracts the `messenger_session` cookie value across all `Cookie` headers.
///
/// Fails closed with `401 Unauthorized` if `messenger_session` appears more than once
/// (including empty or malformed duplicates), is empty, exceeds 256 bytes, is non-UTF8,
/// or contains whitespace or control characters.
pub fn extract_cookie_token(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let mut found: Option<String> = None;
    let target_name = SESSION_COOKIE_NAME.as_bytes();

    for header_val in headers.get_all(COOKIE) {
        for pair in header_val.as_bytes().split(|&b| b == b';') {
            let pair = trim_ows(pair);
            if pair.is_empty() {
                continue;
            }
            let Some(eq_idx) = pair.iter().position(|&b| b == b'=') else {
                if pair == target_name {
                    return Err(AppError::Unauthorized("invalid session cookie".into()));
                }
                continue;
            };
            let name = trim_ows(&pair[..eq_idx]);
            if name != target_name {
                continue;
            }
            if found.is_some() {
                return Err(AppError::Unauthorized(
                    "duplicate session cookie".into(),
                ));
            }
            let value_bytes = trim_ows(&pair[eq_idx + 1..]);
            let value = std::str::from_utf8(value_bytes)
                .map_err(|_| AppError::Unauthorized("invalid session cookie".into()))?;
            if value.is_empty()
                || value.len() > MAX_AUTH_TOKEN_BYTES
                || value.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(AppError::Unauthorized("invalid session cookie".into()));
            }
            found = Some(value.to_string());
        }
    }
    Ok(found)
}

/// Enforces origin-based CSRF protection on cookie-authenticated state-changing requests.
///
/// Bearer-authenticated clients (such as the native CLI) bypass this check because
/// browsers never attach `Authorization` headers automatically.
pub fn verify_cookie_csrf(
    method: &Method,
    headers: &HeaderMap,
    secure_cookies: bool,
    allowed_origins: Option<&[String]>,
) -> Result<(), AppError> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }

    let mut sfs_iter = headers.get_all(&HEADER_SEC_FETCH_SITE).iter();
    let sec_fetch_site = if let Some(first) = sfs_iter.next() {
        if sfs_iter.next().is_some() {
            return Err(AppError::Forbidden(
                "duplicate Sec-Fetch-Site header".into(),
            ));
        }
        let sfs_str = first
            .to_str()
            .map_err(|_| AppError::Forbidden("invalid Sec-Fetch-Site header".into()))?;
        let normalized = sfs_str.trim().to_ascii_lowercase();
        if normalized == "cross-site" {
            return Err(AppError::Forbidden(
                "cross-site cookie request rejected".into(),
            ));
        }
        Some(normalized)
    } else {
        None
    };

    let mut origin_iter = headers.get_all(ORIGIN).iter();
    let Some(first_origin) = origin_iter.next() else {
        return Err(AppError::Forbidden(
            "missing Origin header on cookie-authenticated request".into(),
        ));
    };
    if origin_iter.next().is_some() {
        return Err(AppError::Forbidden("duplicate Origin header".into()));
    }
    let raw_origin = first_origin
        .to_str()
        .map_err(|_| AppError::Forbidden("invalid Origin header".into()))?;
    let origin = crate::config::parse_and_normalize_origin(raw_origin)
        .map_err(|_| AppError::Forbidden("invalid Origin header".into()))?;

    let mut host_iter = headers.get_all(HOST).iter();
    let host_header = if let Some(first_host) = host_iter.next() {
        if host_iter.next().is_some() {
            return Err(AppError::Forbidden("duplicate Host header".into()));
        }
        Some(
            first_host
                .to_str()
                .map_err(|_| AppError::Forbidden("invalid Host header".into()))?,
        )
    } else {
        None
    };

    // 1. Check explicitly allowlisted origins FIRST (permits same-site cross-origin
    //    deployments explicitly opted into via ALLOWED_ORIGINS).
    if let Some(allowlist) = allowed_origins {
        for allowed in allowlist {
            if let Ok(norm) = crate::config::parse_and_normalize_origin(allowed)
                && origin == norm
            {
                return Ok(());
            }
        }
    }

    // 2. Same-origin fallback derived from Host + effective transport scheme.
    //    Reject `Sec-Fetch-Site: same-site` here (only `same-origin`, `none`, or absent).
    let same_origin_sfs_ok = matches!(
        sec_fetch_site.as_deref(),
        None | Some("same-origin") | Some("none")
    );
    if same_origin_sfs_ok
        && let Some(host_val) = host_header
    {
        let host = host_val.trim();
        let expected_scheme = if secure_cookies { "https" } else { "http" };
        let candidate = format!("{expected_scheme}://{host}");
        if let Ok(same_origin) = crate::config::parse_and_normalize_origin(&candidate)
            && origin == same_origin
        {
            return Ok(());
        }
    }

    Err(AppError::Forbidden(
        "cross-origin cookie request rejected".into(),
    ))
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(token) = extract_bearer_token(&parts.headers)? {
            let (user, session_id, token_hash, _expires_at, _last_seen_at) =
                state.authenticate_session(&token).await?;
            return Ok(AuthContext {
                user,
                session_id,
                token_hash,
                via_cookie: false,
            });
        }

        if let Some(token) = extract_cookie_token(&parts.headers)? {
            verify_cookie_csrf(
                &parts.method,
                &parts.headers,
                state.secure_cookies,
                state.allowed_origins.as_deref(),
            )?;
            let (user, session_id, token_hash, _expires_at, _last_seen_at) =
                state.authenticate_session(&token).await?;
            return Ok(AuthContext {
                user,
                session_id,
                token_hash,
                via_cookie: true,
            });
        }

        Err(AppError::Unauthorized(
            "missing Authorization: Bearer <token> or session cookie".into(),
        ))
    }
}

pub(super) struct ClientIp(pub(super) IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        Ok(ClientIp(ip))
    }
}

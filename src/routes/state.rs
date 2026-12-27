use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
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
use crate::models::{User, utc_now_micros};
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
    pub allow_registration: bool,
    pub registration_invite_code: Option<Zeroizing<String>>,
    pub max_messages_per_minute: usize,
    pub max_attachments_per_minute: usize,
    pub max_total_attachment_bytes: u64,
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
            .finish()
    }
}

impl AppState {
    pub fn new(store: MirroredStore) -> Self {
        Self::with_admin_token(store, None)
    }

    pub fn with_admin_token(store: MirroredStore, admin_token: Option<String>) -> Self {
        Self {
            store,
            hub: ConnectionHub::new(),
            admin_token: admin_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            tls_enabled: false,
            allow_registration: true,
            registration_invite_code: None,
            max_messages_per_minute: DEFAULT_MAX_MESSAGES_PER_MINUTE,
            max_attachments_per_minute: DEFAULT_MAX_ATTACHMENTS_PER_MINUTE,
            max_total_attachment_bytes: DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES,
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

    pub fn with_tls_enabled(mut self, enabled: bool) -> Self {
        self.tls_enabled = enabled;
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

    pub fn registration_mode(&self) -> &'static str {
        if !self.allow_registration {
            "disabled"
        } else if self.registration_invite_code.is_some() {
            "invite_only"
        } else {
            "open"
        }
    }

    /// Validates a raw bearer token against its SHA-256 hash stored in `sessions`,
    /// failing closed when `expires_at` is missing or elapsed, and returning the
    /// authenticated [`User`], session token hash, and expiration timestamp.
    pub async fn authenticate_session(
        &self,
        raw_token: &str,
    ) -> Result<(User, String, OffsetDateTime), AppError> {
        let token_hash = crypto::hash_session_token(raw_token);
        let session = self
            .store
            .get_session(&token_hash)
            .await?
            .ok_or_else(|| AppError::Unauthorized("invalid or expired token".into()))?;

        let Some(expires_at) = session.expires_at else {
            let _ = self.store.delete_session(&token_hash).await;
            return Err(AppError::Unauthorized("invalid or expired token".into()));
        };
        if expires_at <= utc_now_micros() {
            let _ = self.store.delete_session(&token_hash).await;
            return Err(AppError::Unauthorized("invalid or expired token".into()));
        }

        let user = self
            .store
            .get_user_by_id(session.user_id)
            .await?
            .ok_or_else(|| AppError::Unauthorized("session user not found".into()))?;

        Ok((user, token_hash, expires_at))
    }

    pub async fn authenticate_token(&self, token: &str) -> Result<User, AppError> {
        self.authenticate_session(token)
            .await
            .map(|(user, _, _)| user)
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
    /// session has not been revoked or expired.
    pub async fn consume_ws_ticket(
        &self,
        raw_ticket: &str,
    ) -> Result<(User, String, OffsetDateTime), AppError> {
        let ticket_hash = crypto::hash_session_token(raw_ticket);
        let now = Instant::now();

        let entry = {
            let mut guard = self
                .ws_tickets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, e| e.expires_at > now);
            guard.remove(&ticket_hash)
        }
        .ok_or_else(|| AppError::Unauthorized("invalid or expired websocket ticket".into()))?;

        if entry.expires_at <= now {
            return Err(AppError::Unauthorized(
                "invalid or expired websocket ticket".into(),
            ));
        }

        // Verify the backing session was not revoked or expired since the ticket was minted.
        let session = self
            .store
            .get_session(&entry.token_hash)
            .await?
            .ok_or_else(|| AppError::Unauthorized("invalid or expired token".into()))?;
        let Some(expires_at) = session.expires_at else {
            let _ = self.store.delete_session(&entry.token_hash).await;
            return Err(AppError::Unauthorized("invalid or expired token".into()));
        };
        if expires_at <= utc_now_micros() {
            let _ = self.store.delete_session(&entry.token_hash).await;
            return Err(AppError::Unauthorized("invalid or expired token".into()));
        }

        Ok((entry.user, entry.token_hash, expires_at))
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

// ---- Auth Extractors ----

pub struct AuthContext {
    pub user: User,
    pub token_hash: String,
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return None;
    }
    Some(token.to_string())
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(&parts.headers)
            .ok_or_else(|| AppError::Unauthorized("missing Authorization: Bearer <token>".into()))?;
        let (user, token_hash, _expires_at) = state.authenticate_session(&token).await?;
        Ok(AuthContext { user, token_hash })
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

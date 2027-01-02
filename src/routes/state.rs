use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::HeaderName;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{
    DEFAULT_MAX_ATTACHMENTS_PER_MINUTE, DEFAULT_MAX_MESSAGES_PER_MINUTE,
    DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES, compute_secure_cookies, normalize_invite_code,
    registration_mode_str,
};
use crate::crypto;
use crate::error::AppError;
use crate::hub::ConnectionHub;
use crate::models::{
    Conversation, ServerWsMessage, Session, User, normalize_username, utc_now_micros,
};
use crate::storage::mirrored::MirroredStore;

pub(super) use super::extractors::{AuthContext, ClientIp};
use super::rate_limit::{LoginRateLimiter, RegistrationRateLimiter};

/// Maximum concurrent Argon2id registration hashing jobs (isolated from login permits).
const ARGON2_REGISTER_CONCURRENCY: usize = 4;
/// Maximum concurrent Argon2id login verification jobs.
const ARGON2_LOGIN_CONCURRENCY: usize = 8;
const ARGON2_PERMIT_WAIT: Duration = Duration::from_secs(2);
/// Single-use WebSocket ticket lifetime and capacities.
pub(super) const WS_TICKET_TTL: Duration = Duration::from_secs(30);
const WS_TICKET_MAP_CAP: usize = 10_000;
const WS_TICKET_SWEEP_THRESHOLD: usize = 128;
const MAX_WS_TICKETS_PER_USER: usize = 16;

/// Cookie name used for browser `HttpOnly; SameSite=Strict` session authentication.
pub const SESSION_COOKIE_NAME: &str = "messenger_session";
/// Request header opting a login/register/change-password call into cookie-only mode
/// (omitting `token` from the JSON response body while setting `Set-Cookie`).
pub const HEADER_X_AUTH_MODE: HeaderName = HeaderName::from_static("x-auth-mode");
/// Minimum elapsed time before persisting another `last_seen_at` touch to Postgres + `db-engine`.
pub const DEFAULT_SESSION_TOUCH_INTERVAL: time::Duration = time::Duration::minutes(5);

/// Maximum accepted byte length for bearer tokens, session cookies, and WS tickets.
pub(super) const MAX_AUTH_TOKEN_BYTES: usize = 256;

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
    pub(super) group_creations: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
    pub(super) message_rate_limits: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
    pub(super) attachment_rate_limits: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
    pub(super) e2ee_write_rate_limits: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
    pub(super) e2ee_conv_epoch_rate_limits: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
    pub(super) e2ee_backup_rate_limits: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
    pub(super) e2ee_bundle_rate_limits: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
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
            e2ee_write_rate_limits: Arc::new(Mutex::new(HashMap::new())),
            e2ee_conv_epoch_rate_limits: Arc::new(Mutex::new(HashMap::new())),
            e2ee_backup_rate_limits: Arc::new(Mutex::new(HashMap::new())),
            e2ee_bundle_rate_limits: Arc::new(Mutex::new(HashMap::new())),
            ws_tickets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn recompute_secure_cookies(&mut self) {
        self.secure_cookies = compute_secure_cookies(
            self.tls_enabled,
            self.secure_cookies_override,
            self.allowed_origins.as_deref(),
        );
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
        self.registration_invite_code = invite_code.and_then(normalize_invite_code);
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
        registration_mode_str(
            self.allow_registration,
            self.registration_invite_code.is_some(),
        )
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

    async fn evict_expired_session(&self, user_id: Uuid, token_hash: &str) {
        let _ = self.store.delete_session(user_id, token_hash).await;
        self.hub.disconnect_session(user_id, token_hash);
        self.prune_ws_tickets_for_session(token_hash);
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
        let (mut session, user) = self
            .store
            .get_session_with_user(&token_hash)
            .await?
            .ok_or_else(|| AppError::Unauthorized("invalid or expired token".into()))?;

        let now = utc_now_micros();
        if self.session_is_expired(&session, now) {
            self.evict_expired_session(session.user_id, &token_hash)
                .await;
            return Err(AppError::Unauthorized("invalid or expired token".into()));
        }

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

    /// Fetches `conversation_id` and verifies `user_id` is a current member.
    pub(super) async fn require_conversation_member(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> Result<Conversation, AppError> {
        let conv = self
            .store
            .get_conversation(conversation_id)
            .await?
            .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;
        if !conv.has_member(user_id) {
            return Err(AppError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }
        Ok(conv)
    }

    /// Resolves a target user by `user_id`, `username`, or both (failing with `400` if both
    /// are supplied and refer to different users).
    pub(super) async fn resolve_target_user(
        &self,
        user_id: Option<Uuid>,
        username: Option<String>,
        id_field: &str,
        name_field: &str,
        not_found_label: &str,
    ) -> Result<User, AppError> {
        match (user_id, username) {
            (Some(id), maybe_raw_name) => {
                let user = self
                    .store
                    .get_user_by_id(id)
                    .await?
                    .ok_or_else(|| AppError::NotFound(format!("{not_found_label} not found")))?;
                if let Some(raw_name) = maybe_raw_name {
                    let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
                    if user.username != name {
                        return Err(AppError::BadRequest(format!(
                            "{id_field} and {name_field} refer to different users"
                        )));
                    }
                }
                Ok(user)
            }
            (None, Some(raw_name)) => {
                let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
                self.store
                    .get_user_by_username(&name)
                    .await?
                    .ok_or_else(|| {
                        AppError::NotFound(format!("{not_found_label} '{name}' not found"))
                    })
            }
            (None, None) => Err(AppError::BadRequest(format!(
                "either {id_field} or {name_field} is required"
            ))),
        }
    }

    /// Broadcasts `ConversationUpdated` to every current member of `conv`.
    pub(super) fn broadcast_conversation_updated(&self, conv: &Conversation) {
        for &member_id in &conv.members {
            self.hub.send_to_user(
                member_id,
                ServerWsMessage::ConversationUpdated {
                    conversation: conv.clone(),
                },
            );
        }
    }

    /// Broadcasts an E2EE identity or device lifecycle event to the actor's own
    /// live sessions and to every co-member sharing at least one conversation with
    /// the actor so peers refresh bundles immediately without polling.
    pub(super) async fn broadcast_e2ee_peer_event(&self, actor_id: Uuid, msg: ServerWsMessage) {
        let mut recipients = std::collections::HashSet::new();
        recipients.insert(actor_id);
        match self.store.list_e2ee_peer_user_ids(actor_id).await {
            Ok(peer_ids) => {
                for peer_id in peer_ids {
                    recipients.insert(peer_id);
                }
            }
            Err(err) => {
                tracing::warn!(
                    user_id = %actor_id,
                    error = %err,
                    "failed to list E2EE peers for broadcast; notifying actor only"
                );
            }
        }
        for uid in recipients {
            self.hub.send_to_user(uid, msg.clone());
        }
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
        if guard.len() >= WS_TICKET_SWEEP_THRESHOLD {
            guard.retain(|_, entry| entry.expires_at > now);
        }

        // Enforce per-user ticket quota so one user cannot evict other users' tickets.
        loop {
            let user_ticket_count = guard
                .values()
                .filter(|e| e.user.id == user_id && e.expires_at > now)
                .count();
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
            guard.retain(|_, entry| entry.expires_at > now);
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
            let removed = guard.remove(&ticket_hash);
            if guard.len() >= WS_TICKET_SWEEP_THRESHOLD {
                guard.retain(|_, e| e.expires_at > now_inst);
            }
            removed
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
            self.evict_expired_session(session.user_id, &entry.token_hash)
                .await;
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
    let expected_digest = crate::models::sha256_bytes(expected.as_bytes());
    let provided_digest = crate::models::sha256_bytes(provided.as_bytes());
    constant_time_eq(&expected_digest, &provided_digest)
}

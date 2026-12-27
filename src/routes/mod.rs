pub mod ws;

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_SECURITY_POLICY,
    CONTENT_TYPE, ETAG, HeaderName, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post};
use axum::{Json, Router};
use time::OffsetDateTime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::services::ServeFile;
use tower_http::trace::TraceLayer;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{
    DEFAULT_MAX_ATTACHMENTS_PER_MINUTE, DEFAULT_MAX_MESSAGES_PER_MINUTE,
    DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES,
};
use crate::crypto;
use crate::error::AppError;
use crate::hub::{ConnId, ConnectionHub};
use crate::models::{
    Attachment, AttachmentMeta, Conversation, ConversationKind, ConversationSummary,
    MAX_GROUP_MEMBERS, MAX_IMAGE_BYTES, Message, ReadCursor, ServerWsMessage, Session, User,
    detect_image_content_type, direct_conversation_key, has_visible_message_content,
    normalize_group_name, normalize_username, sanitize_attachment_filename, sha256_hex,
    utc_now_micros,
};
use crate::storage::mirrored::MirroredStore;
use crate::storage::{AuditReport, NewMessage, ValidationStats};

const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const MAX_CONTENT_TYPE_LEN: usize = 64;
const MAX_CLIENT_MSG_ID_LEN: usize = 128;
const DEFAULT_HISTORY_LIMIT: usize = 50;
const MAX_HISTORY_LIMIT: usize = 200;

/// Default session lifetime in days.
pub const SESSION_TTL_DAYS: i64 = 30;
/// Maximum concurrent Argon2id registration hashing jobs (isolated from login permits).
const ARGON2_REGISTER_CONCURRENCY: usize = 4;
/// Maximum concurrent Argon2id login verification jobs.
const ARGON2_LOGIN_CONCURRENCY: usize = 8;
const ARGON2_PERMIT_WAIT: Duration = Duration::from_secs(2);
/// Failed/in-flight login throttling limits within the sliding window.
const LOGIN_MAX_IP_USER_ATTEMPTS: usize = 10;
const LOGIN_MAX_IP_ATTEMPTS: usize = 30;
const LOGIN_MAX_USER_ATTEMPTS: usize = 50;
const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_FAILURE_MAP_CAP: usize = 10_000;
/// Per-IP registration throttling limits within the sliding window.
const REGISTER_MAX_IP_ATTEMPTS: usize = 20;
const REGISTER_MAX_IP_INVITE_FAILURES: usize = 10;
const REGISTER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const REGISTER_RATE_LIMIT_MAP_CAP: usize = 10_000;
/// Group creation throttling: max group creations per user within the sliding window.
const GROUP_CREATE_MAX_PER_WINDOW: usize = 20;
const GROUP_CREATE_WINDOW: Duration = Duration::from_secs(60);
const USER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const USER_RATE_LIMIT_MAP_CAP: usize = 10_000;
/// Single-use WebSocket ticket lifetime and capacities.
const WS_TICKET_TTL: Duration = Duration::from_secs(30);
const WS_TICKET_MAP_CAP: usize = 10_000;
const MAX_WS_TICKETS_PER_USER: usize = 16;
/// HTTP request timeouts (mitigates slow-body Slowloris).
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_UPLOAD_TIMEOUT: Duration = Duration::from_secs(120);

struct WsTicketEntry {
    user: User,
    token_hash: String,
    expires_at: Instant,
}

#[derive(Default)]
struct LoginBucket {
    in_flight: usize,
    failures: Vec<Instant>,
}

impl LoginBucket {
    fn prune(&mut self, cutoff: Instant) {
        self.failures.retain(|&t| t > cutoff);
    }

    fn active_count(&self) -> usize {
        self.in_flight.saturating_add(self.failures.len())
    }

    fn is_empty(&self) -> bool {
        self.in_flight == 0 && self.failures.is_empty()
    }
}

#[derive(Default)]
struct LoginRateLimiter {
    by_ip_user: HashMap<(IpAddr, String), LoginBucket>,
    by_ip: HashMap<IpAddr, LoginBucket>,
    by_user: HashMap<String, LoginBucket>,
}

/// RAII reservation for an in-flight login verification attempt.
///
/// Created atomically under the rate-limiter mutex before Argon2id runs so
/// concurrent bursts can never bypass bucket caps. Calling [`Self::mark_succeeded`]
/// or [`Self::cancel`] releases `in_flight` without adding a failure; dropping the
/// guard otherwise (verification mismatch, disconnect, or panic) converts the
/// in-flight reservation into a recorded failure timestamp in all three buckets.
struct LoginAttemptGuard {
    limiter: Arc<Mutex<LoginRateLimiter>>,
    client_ip: IpAddr,
    username: String,
    settled: bool,
}

impl LoginAttemptGuard {
    fn mark_succeeded(mut self) {
        self.settled = true;
        self.release_in_flight();
    }

    fn cancel(mut self) {
        self.settled = true;
        self.release_in_flight();
    }

    fn release_in_flight(&self) {
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        let ip_user_key = (self.client_ip, self.username.clone());
        decrement_login_in_flight(&mut guard.by_ip_user, &ip_user_key);
        decrement_login_in_flight(&mut guard.by_ip, &self.client_ip);
        decrement_login_in_flight(&mut guard.by_user, &self.username);
    }
}

impl Drop for LoginAttemptGuard {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(LOGIN_FAILURE_WINDOW).unwrap_or(now);
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        let ip_user_key = (self.client_ip, self.username.clone());
        convert_in_flight_to_failure(&mut guard.by_ip_user, ip_user_key, now, cutoff);
        convert_in_flight_to_failure(&mut guard.by_ip, self.client_ip, now, cutoff);
        convert_in_flight_to_failure(&mut guard.by_user, self.username.clone(), now, cutoff);
    }
}

#[derive(Default)]
struct RegistrationRateLimiter {
    attempts_by_ip: HashMap<IpAddr, Vec<Instant>>,
    invite_failures_by_ip: HashMap<IpAddr, LoginBucket>,
}

/// RAII reservation for an in-flight invite-code verification during registration.
///
/// Created atomically under `registration_limiter` before `constant_time_token_eq`
/// runs so parallel bursts cannot exceed `REGISTER_MAX_IP_INVITE_FAILURES`. Calling
/// [`Self::mark_passed`] releases `in_flight`; dropping otherwise records a failed
/// invite-code attempt timestamp for the client IP.
struct RegistrationInviteCheckGuard {
    limiter: Arc<Mutex<RegistrationRateLimiter>>,
    client_ip: IpAddr,
    passed: bool,
}

impl RegistrationInviteCheckGuard {
    fn mark_passed(mut self) {
        self.passed = true;
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        decrement_login_in_flight(&mut guard.invite_failures_by_ip, &self.client_ip);
    }
}

impl Drop for RegistrationInviteCheckGuard {
    fn drop(&mut self) {
        if self.passed {
            return;
        }
        let now = Instant::now();
        let cutoff = now
            .checked_sub(REGISTER_RATE_LIMIT_WINDOW)
            .unwrap_or(now);
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        convert_in_flight_to_failure_with_cap(
            &mut guard.invite_failures_by_ip,
            self.client_ip,
            now,
            cutoff,
            REGISTER_RATE_LIMIT_MAP_CAP,
        );
    }
}

fn check_login_bucket<K: Eq + Hash>(
    map: &mut HashMap<K, LoginBucket>,
    key: &K,
    cutoff: Instant,
    limit: usize,
) -> bool {
    if let Some(bucket) = map.get_mut(key) {
        bucket.prune(cutoff);
        if bucket.active_count() >= limit {
            return false;
        }
        if bucket.is_empty() {
            map.remove(key);
        }
    }
    true
}

fn enforce_login_map_cap_with_cap<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: &K,
    cutoff: Instant,
    cap: usize,
) {
    if map.len() < cap || map.contains_key(key) {
        return;
    }
    map.retain(|_, b| {
        b.prune(cutoff);
        !b.is_empty()
    });
    // Fail closed: evict the oldest inactive entry first, falling back to oldest overall.
    while map.len() >= cap {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, b)| (b.in_flight > 0, b.failures.last().copied().unwrap_or(cutoff)))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest_key);
    }
}

fn enforce_login_map_cap<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: &K,
    cutoff: Instant,
) {
    enforce_login_map_cap_with_cap(map, key, cutoff, LOGIN_FAILURE_MAP_CAP);
}

fn enforce_sliding_window_map_cap<K: Eq + Hash + Copy>(
    map: &mut HashMap<K, Vec<Instant>>,
    key: &K,
    cutoff: Instant,
    cap: usize,
) {
    if map.len() < cap || map.contains_key(key) {
        return;
    }
    map.retain(|_, ts| {
        ts.retain(|&t| t > cutoff);
        !ts.is_empty()
    });
    while map.len() >= cap {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, ts)| ts.last().copied().unwrap_or(cutoff))
            .map(|(&k, _)| k)
        else {
            break;
        };
        map.remove(&oldest_key);
    }
}

fn decrement_login_in_flight<K: Eq + Hash>(map: &mut HashMap<K, LoginBucket>, key: &K) {
    if let Some(bucket) = map.get_mut(key) {
        bucket.in_flight = bucket.in_flight.saturating_sub(1);
        if bucket.is_empty() {
            map.remove(key);
        }
    }
}

fn convert_in_flight_to_failure_with_cap<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: K,
    now: Instant,
    cutoff: Instant,
    cap: usize,
) {
    enforce_login_map_cap_with_cap(map, &key, cutoff, cap);
    let bucket = map.entry(key).or_default();
    bucket.in_flight = bucket.in_flight.saturating_sub(1);
    bucket.prune(cutoff);
    bucket.failures.push(now);
}

fn convert_in_flight_to_failure<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: K,
    now: Instant,
    cutoff: Instant,
) {
    convert_in_flight_to_failure_with_cap(map, key, now, cutoff, LOGIN_FAILURE_MAP_CAP);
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
    login_limiter: Arc<Mutex<LoginRateLimiter>>,
    registration_limiter: Arc<Mutex<RegistrationRateLimiter>>,
    group_creations: Arc<Mutex<HashMap<Uuid, Vec<Instant>>>>,
    message_rate_limits: Arc<Mutex<HashMap<Uuid, Vec<Instant>>>>,
    attachment_rate_limits: Arc<Mutex<HashMap<Uuid, Vec<Instant>>>>,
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

    async fn acquire_argon2_register_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AppError> {
        Self::acquire_argon2_permit(&self.argon2_register_permits).await
    }

    async fn acquire_argon2_login_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AppError> {
        Self::acquire_argon2_permit(&self.argon2_login_permits).await
    }

    fn reserve_login_attempt(
        &self,
        client_ip: IpAddr,
        username: &str,
    ) -> Result<LoginAttemptGuard, AppError> {
        let now = Instant::now();
        let cutoff = now.checked_sub(LOGIN_FAILURE_WINDOW).unwrap_or(now);
        let ip_user_key = (client_ip, username.to_string());
        let mut guard = self
            .login_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let ip_user_ok = check_login_bucket(
            &mut guard.by_ip_user,
            &ip_user_key,
            cutoff,
            LOGIN_MAX_IP_USER_ATTEMPTS,
        );
        let ip_ok = check_login_bucket(&mut guard.by_ip, &client_ip, cutoff, LOGIN_MAX_IP_ATTEMPTS);
        let user_ok = check_login_bucket(
            &mut guard.by_user,
            &ip_user_key.1,
            cutoff,
            LOGIN_MAX_USER_ATTEMPTS,
        );
        if !ip_user_ok || !ip_ok || !user_ok {
            return Err(AppError::TooManyRequests(
                "too many failed login attempts; please wait a minute and try again".into(),
            ));
        }

        enforce_login_map_cap(&mut guard.by_ip_user, &ip_user_key, cutoff);
        enforce_login_map_cap(&mut guard.by_ip, &client_ip, cutoff);
        enforce_login_map_cap(&mut guard.by_user, &ip_user_key.1, cutoff);

        guard.by_ip_user.entry(ip_user_key.clone()).or_default().in_flight += 1;
        guard.by_ip.entry(client_ip).or_default().in_flight += 1;
        guard.by_user.entry(ip_user_key.1.clone()).or_default().in_flight += 1;

        Ok(LoginAttemptGuard {
            limiter: Arc::clone(&self.login_limiter),
            client_ip,
            username: ip_user_key.1,
            settled: false,
        })
    }

    fn reserve_registration_attempt(
        &self,
        client_ip: IpAddr,
        require_invite: bool,
    ) -> Result<Option<RegistrationInviteCheckGuard>, AppError> {
        let now = Instant::now();
        let cutoff = now
            .checked_sub(REGISTER_RATE_LIMIT_WINDOW)
            .unwrap_or(now);
        let mut guard = self
            .registration_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if let Some(timestamps) = guard.attempts_by_ip.get_mut(&client_ip) {
            timestamps.retain(|&t| t > cutoff);
            if timestamps.len() >= REGISTER_MAX_IP_ATTEMPTS {
                return Err(AppError::TooManyRequests(
                    "too many registration attempts; please wait a minute and try again".into(),
                ));
            }
            if timestamps.is_empty() {
                guard.attempts_by_ip.remove(&client_ip);
            }
        }

        if require_invite
            && !check_login_bucket(
                &mut guard.invite_failures_by_ip,
                &client_ip,
                cutoff,
                REGISTER_MAX_IP_INVITE_FAILURES,
            )
        {
            return Err(AppError::TooManyRequests(
                "too many failed invite code attempts; please wait a minute and try again".into(),
            ));
        }

        enforce_sliding_window_map_cap(
            &mut guard.attempts_by_ip,
            &client_ip,
            cutoff,
            REGISTER_RATE_LIMIT_MAP_CAP,
        );
        guard.attempts_by_ip.entry(client_ip).or_default().push(now);

        let invite_guard = if require_invite {
            enforce_login_map_cap_with_cap(
                &mut guard.invite_failures_by_ip,
                &client_ip,
                cutoff,
                REGISTER_RATE_LIMIT_MAP_CAP,
            );
            guard
                .invite_failures_by_ip
                .entry(client_ip)
                .or_default()
                .in_flight += 1;
            Some(RegistrationInviteCheckGuard {
                limiter: Arc::clone(&self.registration_limiter),
                client_ip,
                passed: false,
            })
        } else {
            None
        };

        Ok(invite_guard)
    }

    fn check_sliding_window_rate_limit(
        map: &Mutex<HashMap<Uuid, Vec<Instant>>>,
        user_id: Uuid,
        max_per_window: usize,
        window: Duration,
        error_msg: &str,
    ) -> Result<(), AppError> {
        if max_per_window == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(timestamps) = guard.get_mut(&user_id) {
            timestamps.retain(|&t| t > cutoff);
            if timestamps.len() >= max_per_window {
                return Err(AppError::TooManyRequests(error_msg.into()));
            }
            if timestamps.is_empty() {
                guard.remove(&user_id);
            }
        }
        Ok(())
    }

    fn acquire_sliding_window_rate_limit_slot(
        map: &Mutex<HashMap<Uuid, Vec<Instant>>>,
        user_id: Uuid,
        max_per_window: usize,
        window: Duration,
        error_msg: &str,
    ) -> Result<(), AppError> {
        if max_per_window == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        enforce_sliding_window_map_cap(&mut guard, &user_id, cutoff, USER_RATE_LIMIT_MAP_CAP);
        let entry = guard.entry(user_id).or_default();
        entry.retain(|&t| t > cutoff);
        if entry.len() >= max_per_window {
            return Err(AppError::TooManyRequests(error_msg.into()));
        }
        entry.push(now);
        Ok(())
    }

    fn check_group_create_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.group_creations,
            user_id,
            GROUP_CREATE_MAX_PER_WINDOW,
            GROUP_CREATE_WINDOW,
            "too many group creations; please wait a minute and try again",
        )
    }

    fn acquire_group_create_rate_limit_slot(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.group_creations,
            user_id,
            GROUP_CREATE_MAX_PER_WINDOW,
            GROUP_CREATE_WINDOW,
            "too many group creations; please wait a minute and try again",
        )
    }

    fn check_message_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.message_rate_limits,
            user_id,
            self.max_messages_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "message rate limit exceeded; please slow down and try again shortly",
        )
    }

    fn acquire_message_rate_limit_slot(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.message_rate_limits,
            user_id,
            self.max_messages_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "message rate limit exceeded; please slow down and try again shortly",
        )
    }

    fn check_attachment_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.attachment_rate_limits,
            user_id,
            self.max_attachments_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "attachment upload rate limit exceeded; please wait a minute and try again",
        )
    }

    fn acquire_attachment_rate_limit_slot(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.attachment_rate_limits,
            user_id,
            self.max_attachments_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "attachment upload rate limit exceeded; please wait a minute and try again",
        )
    }

    /// Core 1-1 message pipeline shared by both HTTP `POST /api/v1/messages` and
    /// WebSocket `send_message` frames.
    pub async fn send_direct_message(
        &self,
        sender_id: Uuid,
        input: SendMessageInput,
    ) -> Result<Message, AppError> {
        self.send_direct_message_from_conn(sender_id, None, input)
            .await
    }

    /// Sends a 1-1 message and fans it out to the recipient's live connections as well
    /// as the sender's other connected surfaces (excluding `origin_conn_id`, which
    /// receives the `MessageAck` directly).
    pub async fn send_direct_message_from_conn(
        &self,
        sender_id: Uuid,
        origin_conn_id: Option<ConnId>,
        input: SendMessageInput,
    ) -> Result<Message, AppError> {
        self.check_message_rate_limit(sender_id)?;
        validate_client_msg_id(input.client_msg_id.as_deref())?;

        if input.body.contains('\0') {
            return Err(AppError::BadRequest(
                "message body must not contain NUL bytes".into(),
            ));
        }
        if input.attachment_id.is_none() && !has_visible_message_content(&input.body) {
            return Err(AppError::BadRequest("message body cannot be empty".into()));
        }
        if !input.body.is_empty() && !has_visible_message_content(&input.body) {
            return Err(AppError::BadRequest(
                "message caption cannot be whitespace or invisible characters only".into(),
            ));
        }
        if input.body.len() > MAX_MESSAGE_BYTES {
            return Err(AppError::BadRequest(format!(
                "message body exceeds maximum size of {MAX_MESSAGE_BYTES} bytes"
            )));
        }

        let (conversation, recipient_id) = match (input.conversation_id, input.recipient_id) {
            (Some(conv_id), maybe_recipient) => {
                let conv = self
                    .store
                    .get_conversation(conv_id)
                    .await?
                    .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;
                if !conv.has_member(sender_id) {
                    return Err(AppError::Forbidden(
                        "you are not a member of this conversation".into(),
                    ));
                }
                match conv.kind {
                    ConversationKind::Direct => {
                        let recipient = conv.other_direct_member(sender_id).ok_or_else(|| {
                            AppError::BadRequest("invalid direct conversation".into())
                        })?;
                        if let Some(explicit) = maybe_recipient
                            && explicit != recipient
                        {
                            return Err(AppError::BadRequest(
                                "recipient_id does not match the conversation peer".into(),
                            ));
                        }
                        (conv, Some(recipient))
                    }
                    ConversationKind::Group => {
                        if maybe_recipient.is_some() {
                            return Err(AppError::BadRequest(
                                "recipient_id cannot be set on group messages".into(),
                            ));
                        }
                        (conv, None)
                    }
                }
            }
            (None, Some(recipient_id)) => {
                if recipient_id == sender_id {
                    return Err(AppError::BadRequest(
                        "cannot send a direct message to yourself".into(),
                    ));
                }
                if self.store.get_user_by_id(recipient_id).await?.is_none() {
                    return Err(AppError::NotFound("recipient user not found".into()));
                }
                let conv = self
                    .get_or_create_direct_conversation(sender_id, recipient_id)
                    .await?;
                (conv, Some(recipient_id))
            }
            (None, None) => {
                return Err(AppError::BadRequest(
                    "either recipient_id or conversation_id is required".into(),
                ));
            }
        };

        let attachment_meta = if let Some(att_id) = input.attachment_id {
            let meta = self
                .store
                .get_attachment_meta(att_id)
                .await?
                .ok_or_else(|| AppError::NotFound("attachment not found".into()))?;
            if meta.conversation_id != conversation.id || meta.uploader_id != sender_id {
                return Err(AppError::Forbidden(
                    "you do not have permission to attach this image to this conversation".into(),
                ));
            }
            Some(meta)
        } else {
            None
        };

        let default_ct = attachment_meta
            .as_ref()
            .map(|a| a.content_type.as_str())
            .unwrap_or("text/plain");
        let content_type = input
            .content_type
            .as_deref()
            .unwrap_or(default_ct)
            .trim()
            .to_string();
        if content_type.is_empty()
            || content_type.len() > MAX_CONTENT_TYPE_LEN
            || !content_type
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b))
        {
            return Err(AppError::BadRequest("invalid content_type".into()));
        }

        self.acquire_message_rate_limit_slot(sender_id)?;

        let (mut msg, committed_members) = self
            .store
            .create_message(&NewMessage {
                id: Uuid::new_v4(),
                conversation_id: conversation.id,
                sender_id,
                recipient_id,
                content_type,
                body: input.body,
                attachment_id: input.attachment_id,
                created_at: utc_now_micros(),
            })
            .await?;

        match conversation.kind {
            ConversationKind::Direct => {
                if let Some(recipient_id) = recipient_id {
                    // Attempt immediate real-time delivery over WebSocket if the recipient is online.
                    // Only recipient connections count toward `delivered_at`.
                    let delivered_conns = self.hub.send_to_user(
                        recipient_id,
                        ServerWsMessage::Message {
                            message: msg.clone(),
                        },
                    );

                    if delivered_conns > 0 {
                        let delivered_at = utc_now_micros();
                        match self
                            .store
                            .mark_message_delivered(msg.id, delivered_at)
                            .await
                        {
                            Ok(Some(update)) => {
                                msg = update.message;
                                if update.newly_delivered
                                    && let Some(ts) = msg.delivered_at
                                {
                                    self.hub.send_to_user(
                                        sender_id,
                                        ServerWsMessage::Delivered {
                                            message_id: msg.id,
                                            conversation_id: msg.conversation_id,
                                            delivered_at: ts,
                                        },
                                    );
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                tracing::error!(
                                    message_id = %msg.id,
                                    error = %err,
                                    "failed to persist delivered_at after live push"
                                );
                            }
                        }
                    }
                }
            }
            ConversationKind::Group => {
                // Fan out using the exact post-lock committed member list so a
                // concurrently removed member never receives post-removal pushes.
                for &member_id in &committed_members {
                    if member_id != sender_id {
                        self.hub.send_to_user(
                            member_id,
                            ServerWsMessage::Message {
                                message: msg.clone(),
                            },
                        );
                    }
                }
            }
        }

        // Fan out the sender's own message to their other connected sessions/surfaces
        // (e.g., CLI -> Web or Mobile -> Desktop) so every surface stays live in sync.
        self.hub.send_to_user_except(
            sender_id,
            origin_conn_id,
            ServerWsMessage::Message {
                message: msg.clone(),
            },
        );

        Ok(msg)
    }

    /// Monotonically advances `user_id`'s read cursor in `conversation_id` (clamped to
    /// `conversation.last_seq`) and broadcasts `ReadUpdated` exclusively to `user_id`'s
    /// connected sessions so unread badges clear in lockstep without leaking read state
    /// to peers.
    pub async fn mark_conversation_read(
        &self,
        user_id: Uuid,
        conversation_id: Uuid,
        seq: i64,
    ) -> Result<ReadCursor, AppError> {
        if seq < 0 {
            return Err(AppError::BadRequest("seq must be non-negative".into()));
        }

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

        let update = self
            .store
            .mark_conversation_read(conversation_id, user_id, seq)
            .await?
            .ok_or_else(|| {
                AppError::Forbidden("you are not a member of this conversation".into())
            })?;

        if update.advanced {
            self.hub.send_to_user(
                user_id,
                ServerWsMessage::ReadUpdated {
                    conversation_id,
                    user_id,
                    last_read_seq: update.cursor.last_read_seq,
                },
            );
        }

        Ok(update.cursor)
    }

    pub async fn get_or_create_direct_conversation(
        &self,
        user_a: Uuid,
        user_b: Uuid,
    ) -> Result<Conversation, AppError> {
        if user_a == user_b {
            return Err(AppError::BadRequest(
                "direct conversation requires two distinct users".into(),
            ));
        }

        let mut members = vec![user_a, user_b];
        members.sort();

        let proposed = Conversation {
            id: Uuid::new_v4(),
            kind: ConversationKind::Direct,
            direct_key: Some(direct_conversation_key(user_a, user_b)),
            name: None,
            creator_id: None,
            share_history_with_new_members: false,
            members,
            last_seq: 0,
            created_at: utc_now_micros(),
        };

        let conv = self
            .store
            .get_or_create_direct_conversation(&proposed)
            .await?;
        Ok(conv)
    }
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_options(state, None, None)
}

pub fn build_router_with_cors(state: AppState, allowed_origins: Option<&[String]>) -> Router {
    build_router_with_options(state, allowed_origins, None)
}

pub fn build_router_with_options(
    state: AppState,
    allowed_origins: Option<&[String]>,
    static_dir: Option<&FsPath>,
) -> Router {
    let cors = build_cors_layer(allowed_origins);
    let trace = TraceLayer::new_for_http().make_span_with(|request: &Request<_>| {
        tracing::info_span!(
            "http_request",
            method = %request.method(),
            path = %request.uri().path(),
        )
    });

    let mut router = Router::new()
        .route("/health", get(health))
        .route("/ws", get(ws::ws_handler))
        .route("/api/v1/users/register", post(register_user))
        .route("/api/v1/auth/login", post(login_user))
        .route("/api/v1/auth/logout", post(logout_user))
        .route("/api/v1/auth/ws-ticket", post(create_ws_ticket))
        .route("/api/v1/users/me", get(get_me))
        .route("/api/v1/users", get(list_users))
        .route("/api/v1/conversations", get(list_conversations))
        .route(
            "/api/v1/conversations/direct",
            post(create_direct_conversation),
        )
        .route(
            "/api/v1/conversations/group",
            post(create_group_conversation),
        )
        .route("/api/v1/conversations/{id}", patch(update_conversation))
        .route(
            "/api/v1/conversations/{id}/members",
            post(add_conversation_member),
        )
        .route(
            "/api/v1/conversations/{id}/members/{user_id}",
            delete(remove_conversation_member),
        )
        .route(
            "/api/v1/conversations/{id}/messages",
            get(list_conversation_messages),
        )
        .route(
            "/api/v1/conversations/{id}/read",
            post(mark_conversation_read_http),
        )
        .route(
            "/api/v1/conversations/{id}/images",
            post(upload_conversation_image).layer(DefaultBodyLimit::max(MAX_IMAGE_BYTES + 1)),
        )
        .route("/api/v1/attachments/{id}", get(download_attachment))
        .route("/api/v1/messages", post(send_message_http))
        .route("/api/v1/storage/validation", get(get_storage_validation))
        .route("/api/v1/storage/audit", post(run_storage_audit));

    if let Some(dir) = static_dir {
        let canonical_root = std::fs::canonicalize(dir).ok().map(Arc::new);

        router = router
            .route("/api", any(api_not_found))
            .route("/api/", any(api_not_found))
            .route("/api/{*path}", any(api_not_found))
            .fallback(move |req: Request<Body>| {
                let root = canonical_root.clone();
                async move { serve_static_request(root, req).await }
            });
    }

    router
        .layer(middleware::from_fn(add_request_timeout))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            add_security_headers,
        ))
        .layer(cors)
        .layer(trace)
        .with_state(state)
}

async fn api_not_found() -> AppError {
    AppError::NotFound("endpoint not found".into())
}

async fn add_request_timeout(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    if path == "/ws" {
        return next.run(req).await;
    }
    let timeout = if path.ends_with("/images") {
        HTTP_UPLOAD_TIMEOUT
    } else {
        HTTP_REQUEST_TIMEOUT
    };
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(response) => response,
        Err(_) => AppError::RequestTimeout("request timed out".into()).into_response(),
    }
}

const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";
const TLS_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

async fn add_security_headers(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    insert_header_if_absent(
        headers,
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    insert_header_if_absent(
        headers,
        REFERRER_POLICY,
        HeaderValue::from_static("strict-origin"),
    );
    insert_header_if_absent(headers, X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    let csp = if state.tls_enabled {
        TLS_CSP
    } else {
        DEFAULT_CSP
    };
    insert_header_if_absent(
        headers,
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    if state.tls_enabled {
        insert_header_if_absent(
            headers,
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    if is_api {
        insert_header_if_absent(
            headers,
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    response
}

async fn serve_static_request(canonical_root: Option<Arc<PathBuf>>, req: Request<Body>) -> Response {
    if *req.method() != Method::GET && *req.method() != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(root) = canonical_root else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let target = match resolve_safe_static_target(&root, req.uri().path()) {
        Ok(path) => path,
        Err(status) => return status.into_response(),
    };

    match ServeFile::new(target).try_call(req).await {
        Ok(resp) => resp.into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "failed to serve static file");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn resolve_safe_static_target(
    canonical_root: &FsPath,
    raw_uri_path: &str,
) -> Result<PathBuf, StatusCode> {
    let decoded = percent_decode_path(raw_uri_path).ok_or(StatusCode::BAD_REQUEST)?;
    let trimmed = decoded.trim_start_matches('/');

    let mut candidate = canonical_root.to_path_buf();
    let mut has_segments = false;

    if !trimmed.is_empty() {
        for segment in trimmed.split('/') {
            if segment.is_empty() {
                continue;
            }
            if segment == "."
                || segment == ".."
                || segment.starts_with('.')
                || segment.contains('\\')
                || segment.contains('\0')
                || segment.chars().any(char::is_control)
            {
                return Err(StatusCode::NOT_FOUND);
            }
            candidate.push(segment);
            has_segments = true;

            if let Ok(meta) = std::fs::symlink_metadata(&candidate)
                && meta.file_type().is_symlink()
            {
                let canonical_step =
                    std::fs::canonicalize(&candidate).map_err(|_| StatusCode::NOT_FOUND)?;
                if !canonical_step.starts_with(canonical_root) {
                    return Err(StatusCode::NOT_FOUND);
                }
            }
        }
    }

    if has_segments {
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => {
                let canonical_target =
                    std::fs::canonicalize(&candidate).map_err(|_| StatusCode::NOT_FOUND)?;
                if !canonical_target.starts_with(canonical_root) {
                    return Err(StatusCode::NOT_FOUND);
                }
                if canonical_target.is_file() {
                    return Ok(canonical_target);
                }
                if canonical_target.is_dir() {
                    let dir_index = canonical_target.join("index.html");
                    if let Ok(canonical_dir_index) = std::fs::canonicalize(&dir_index)
                        && canonical_dir_index.starts_with(canonical_root)
                        && canonical_dir_index.is_file()
                    {
                        return Ok(canonical_dir_index);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Fall through to SPA index.html for client-side routes.
            }
            Err(_) => return Err(StatusCode::NOT_FOUND),
        }
    }

    let root_index = canonical_root.join("index.html");
    let canonical_index = std::fs::canonicalize(&root_index).map_err(|_| StatusCode::NOT_FOUND)?;
    if !canonical_index.starts_with(canonical_root) || !canonical_index.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(canonical_index)
}

fn percent_decode_path(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = decode_hex_nibble(bytes[i + 1])?;
            let lo = decode_hex_nibble(bytes[i + 2])?;
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte == 0 {
                return None;
            }
            out.push(decoded_byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn insert_header_if_absent(headers: &mut HeaderMap, name: HeaderName, value: HeaderValue) {
    if !headers.contains_key(&name) {
        headers.insert(name, value);
    }
}

const HEADER_X_FILENAME: HeaderName = HeaderName::from_static("x-filename");
const HEADER_X_CONTENT_SHA256: HeaderName = HeaderName::from_static("x-content-sha256");

fn build_cors_layer(allowed_origins: Option<&[String]>) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE, HEADER_X_FILENAME])
        .expose_headers([HEADER_X_CONTENT_SHA256, ETAG, CONTENT_DISPOSITION]);

    match allowed_origins {
        Some(origins) if !origins.is_empty() => {
            let parsed: Vec<HeaderValue> = origins
                .iter()
                .filter_map(|o| match o.parse::<HeaderValue>() {
                    Ok(v) => Some(v),
                    Err(err) => {
                        tracing::error!(origin = %o, error = %err, "ignoring invalid CORS origin");
                        None
                    }
                })
                .collect();
            base.allow_origin(AllowOrigin::list(parsed))
        }
        _ => base.allow_origin(Any),
    }
}

fn validate_client_msg_id(client_msg_id: Option<&str>) -> Result<(), AppError> {
    if let Some(id) = client_msg_id {
        if id.len() > MAX_CLIENT_MSG_ID_LEN {
            return Err(AppError::BadRequest(format!(
                "client_msg_id exceeds maximum length of {MAX_CLIENT_MSG_ID_LEN} bytes"
            )));
        }
        if id.chars().any(char::is_control) {
            return Err(AppError::BadRequest(
                "client_msg_id must not contain control characters".into(),
            ));
        }
    }
    Ok(())
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let expected_digest: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
    let provided_digest: [u8; 32] = Sha256::digest(provided.as_bytes()).into();
    constant_time_eq(&expected_digest, &provided_digest)
}

// ---- Auth Extractors ----

pub struct AuthContext {
    pub user: User,
    pub token_hash: String,
}

pub struct AdminAuth;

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

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let expected = state.admin_token.as_deref().ok_or_else(|| {
            AppError::ServiceUnavailable(
                "storage admin endpoints disabled; set ADMIN_TOKEN".into(),
            )
        })?;
        let provided = extract_bearer_token(&parts.headers)
            .ok_or_else(|| AppError::Unauthorized("missing Authorization: Bearer <token>".into()))?;
        if !constant_time_token_eq(expected, &provided) {
            return Err(AppError::Unauthorized("invalid admin token".into()));
        }
        Ok(AdminAuth)
    }
}

// ---- Handlers ----

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    postgres: &'static str,
    custom_db_file_bytes: Option<u64>,
    online_users: usize,
    tls: bool,
    encryption_at_rest: bool,
    registration_mode: &'static str,
}

async fn health(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let pg_ok = state.store.ping_postgres().await.is_ok();
    let status = if pg_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(HealthResponse {
            status: if pg_ok { "ok" } else { "degraded" },
            postgres: if pg_ok { "connected" } else { "unreachable" },
            custom_db_file_bytes: state.store.custom_db().file_size_bytes(),
            online_users: state.hub.online_user_count(),
            tls: state.tls_enabled,
            encryption_at_rest: state.store.encryption_enabled(),
            registration_mode: state.registration_mode(),
        }),
    )
}

fn deserialize_zeroizing_string<'de, D>(
    deserializer: D,
) -> Result<zeroize::Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(zeroize::Zeroizing::new)
}

fn deserialize_opt_zeroizing_string<'de, D>(
    deserializer: D,
) -> Result<Option<zeroize::Zeroizing<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|opt| opt.map(zeroize::Zeroizing::new))
}

#[derive(Deserialize)]
struct AuthRequest {
    username: String,
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    password: zeroize::Zeroizing<String>,
}

impl std::fmt::Debug for AuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRequest")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
struct RegisterRequest {
    username: String,
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    password: zeroize::Zeroizing<String>,
    #[serde(default, deserialize_with = "deserialize_opt_zeroizing_string")]
    invite_code: Option<zeroize::Zeroizing<String>>,
}

impl std::fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
pub struct AuthResponse {
    pub user: User,
    pub token: String,
}

impl std::fmt::Debug for AuthResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthResponse")
            .field("user", &self.user)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

async fn register_user(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), AppError> {
    if !state.allow_registration {
        return Err(AppError::Forbidden(
            "registration is disabled on this server".into(),
        ));
    }

    let invite_guard = state
        .reserve_registration_attempt(client_ip, state.registration_invite_code.is_some())?;

    if let Some(expected_code) = state.registration_invite_code.as_deref() {
        let provided = req
            .invite_code
            .as_deref()
            .map(|s| s.trim())
            .unwrap_or("");
        if provided.is_empty() || !constant_time_token_eq(expected_code, provided) {
            drop(invite_guard);
            return Err(AppError::Forbidden(
                "registration requires a valid invite code".into(),
            ));
        }
        if let Some(guard) = invite_guard {
            guard.mark_passed();
        }
    }

    let username = normalize_username(&req.username).map_err(AppError::BadRequest)?;
    crypto::validate_password(&req.password).map_err(AppError::BadRequest)?;

    // Reject duplicate usernames before spending Argon2id CPU/RAM permits.
    if state.store.get_user_by_username(&username).await?.is_some() {
        return Err(AppError::Conflict("username already taken".into()));
    }

    let permit = state.acquire_argon2_register_permit().await?;
    let password = req.password;
    let password_hash = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        crypto::hash_password(&password)
    })
    .await
    .map_err(|e| AppError::Internal(format!("password hashing task failed: {e}")))?
    .map_err(AppError::Internal)?;

    let now = utc_now_micros();
    let user = User {
        id: Uuid::new_v4(),
        username,
        created_at: now,
    };
    state
        .store
        .create_user_with_password(&user, Some(password_hash))
        .await?;

    let raw_token = crypto::generate_session_token();
    let session = Session {
        token: crypto::hash_session_token(&raw_token),
        user_id: user.id,
        created_at: now,
        expires_at: Some(now + time::Duration::days(SESSION_TTL_DAYS)),
    };
    state.store.create_session(&session).await?;

    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            user,
            token: raw_token,
        }),
    ))
}

struct ClientIp(IpAddr);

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

async fn login_user(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, AppError> {
    let username = normalize_username(&req.username).map_err(AppError::BadRequest)?;
    if req.password.is_empty() {
        return Err(AppError::BadRequest("password is required".into()));
    }
    if req.password.len() > crypto::MAX_PASSWORD_LEN {
        return Err(AppError::BadRequest(format!(
            "password must be at most {} bytes",
            crypto::MAX_PASSWORD_LEN
        )));
    }

    let attempt_guard = state.reserve_login_attempt(client_ip, &username)?;

    let maybe_creds = match state.store.get_user_credentials_by_username(&username).await {
        Ok(creds) => creds,
        Err(err) => {
            attempt_guard.cancel();
            return Err(err.into());
        }
    };
    let permit = match state.acquire_argon2_login_permit().await {
        Ok(permit) => permit,
        Err(err) => {
            attempt_guard.cancel();
            return Err(err);
        }
    };
    let password = req.password;
    let hash_opt = maybe_creds.as_ref().and_then(|c| c.password_hash.clone());

    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match hash_opt {
            Some(hash) => crypto::verify_password(&password, &hash),
            None => {
                crypto::dummy_verify_password(&password);
                false
            }
        }
    })
    .await
    .map_err(|e| AppError::Internal(format!("password verification task failed: {e}")))?;

    if !verified {
        drop(attempt_guard);
        return Err(AppError::Unauthorized(
            "invalid username or password".into(),
        ));
    }

    attempt_guard.mark_succeeded();

    let user = maybe_creds
        .expect("verified login implies user credentials exist")
        .user;

    let now = utc_now_micros();
    let raw_token = crypto::generate_session_token();
    let session = Session {
        token: crypto::hash_session_token(&raw_token),
        user_id: user.id,
        created_at: now,
        expires_at: Some(now + time::Duration::days(SESSION_TTL_DAYS)),
    };
    state.store.create_session(&session).await?;

    Ok(Json(AuthResponse {
        user,
        token: raw_token,
    }))
}

async fn logout_user(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<StatusCode, AppError> {
    state.store.delete_session(&auth.token_hash).await?;
    state.hub.disconnect_session(auth.user.id, &auth.token_hash);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize)]
pub struct WsTicketResponse {
    pub ticket: String,
    pub expires_in_seconds: u64,
}

impl std::fmt::Debug for WsTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsTicketResponse")
            .field("ticket", &"[REDACTED]")
            .field("expires_in_seconds", &self.expires_in_seconds)
            .finish()
    }
}

async fn create_ws_ticket(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Json<WsTicketResponse> {
    let ticket = state.issue_ws_ticket(auth.user, auth.token_hash);
    Json(WsTicketResponse {
        ticket,
        expires_in_seconds: WS_TICKET_TTL.as_secs(),
    })
}

async fn get_me(auth: AuthContext) -> Json<User> {
    Json(auth.user)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UsersListResponse {
    pub users: Vec<User>,
}

async fn list_users(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> Result<Json<UsersListResponse>, AppError> {
    let users = state.store.list_users().await?;
    Ok(Json(UsersListResponse { users }))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConversationsListResponse {
    pub conversations: Vec<ConversationSummary>,
}

async fn list_conversations(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<ConversationsListResponse>, AppError> {
    let conversations = state
        .store
        .list_user_conversation_summaries(auth.user.id)
        .await?;
    Ok(Json(ConversationsListResponse { conversations }))
}

#[derive(Debug, Deserialize)]
struct DirectConversationRequest {
    #[serde(default)]
    peer_user_id: Option<Uuid>,
    #[serde(default)]
    peer_username: Option<String>,
}

async fn create_direct_conversation(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<DirectConversationRequest>,
) -> Result<Json<Conversation>, AppError> {
    let peer = match (req.peer_user_id, req.peer_username) {
        (Some(id), maybe_raw_name) => {
            let user = state
                .store
                .get_user_by_id(id)
                .await?
                .ok_or_else(|| AppError::NotFound("peer user not found".into()))?;
            if let Some(raw_name) = maybe_raw_name {
                let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
                if user.username != name {
                    return Err(AppError::BadRequest(
                        "peer_user_id and peer_username refer to different users".into(),
                    ));
                }
            }
            user
        }
        (None, Some(raw_name)) => {
            let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
            state
                .store
                .get_user_by_username(&name)
                .await?
                .ok_or_else(|| AppError::NotFound(format!("peer user '{name}' not found")))?
        }
        (None, None) => {
            return Err(AppError::BadRequest(
                "either peer_user_id or peer_username is required".into(),
            ));
        }
    };

    let conv = state
        .get_or_create_direct_conversation(auth.user.id, peer.id)
        .await?;
    Ok(Json(conv))
}

#[derive(Debug, Deserialize)]
struct CreateGroupRequest {
    name: String,
    #[serde(default)]
    member_ids: Vec<Uuid>,
    #[serde(default)]
    member_usernames: Vec<String>,
    #[serde(default)]
    share_history_with_new_members: bool,
}

async fn create_group_conversation(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<Conversation>), AppError> {
    if req
        .member_ids
        .len()
        .saturating_add(req.member_usernames.len())
        > MAX_GROUP_MEMBERS * 2
    {
        return Err(AppError::BadRequest(format!(
            "too many member entries (maximum {})",
            MAX_GROUP_MEMBERS * 2
        )));
    }

    state.check_group_create_rate_limit(auth.user.id)?;

    let name = normalize_group_name(&req.name).map_err(AppError::BadRequest)?;

    let unique_ids: BTreeSet<Uuid> = req.member_ids.into_iter().collect();
    let mut unique_usernames = BTreeSet::new();
    for raw_name in req.member_usernames {
        let normalized = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
        unique_usernames.insert(normalized);
    }

    let non_self_ids = unique_ids.iter().filter(|&&id| id != auth.user.id).count();
    let non_self_usernames = unique_usernames
        .iter()
        .filter(|u| u.as_str() != auth.user.username.as_str())
        .count();
    if non_self_ids >= MAX_GROUP_MEMBERS || non_self_usernames >= MAX_GROUP_MEMBERS {
        return Err(AppError::BadRequest(format!(
            "group conversation cannot exceed {MAX_GROUP_MEMBERS} members"
        )));
    }

    let mut resolved_members = BTreeSet::new();
    resolved_members.insert(auth.user.id);

    for uid in unique_ids {
        if uid == auth.user.id {
            continue;
        }
        if resolved_members.len() >= MAX_GROUP_MEMBERS {
            return Err(AppError::BadRequest(format!(
                "group conversation cannot exceed {MAX_GROUP_MEMBERS} members"
            )));
        }
        state
            .store
            .get_user_by_id(uid)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("member user '{uid}' not found")))?;
        resolved_members.insert(uid);
    }

    for uname in unique_usernames {
        if uname == auth.user.username {
            continue;
        }
        let user = state
            .store
            .get_user_by_username(&uname)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("member user '{uname}' not found")))?;
        resolved_members.insert(user.id);
        if resolved_members.len() > MAX_GROUP_MEMBERS {
            return Err(AppError::BadRequest(format!(
                "group conversation cannot exceed {MAX_GROUP_MEMBERS} members"
            )));
        }
    }

    let members: Vec<Uuid> = resolved_members.into_iter().collect();
    if members.len() < 2 {
        return Err(AppError::BadRequest(
            "group conversation requires at least 2 members".into(),
        ));
    }

    state.acquire_group_create_rate_limit_slot(auth.user.id)?;

    let proposed = Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Group,
        direct_key: None,
        name: Some(name),
        creator_id: Some(auth.user.id),
        share_history_with_new_members: req.share_history_with_new_members,
        members,
        last_seq: 0,
        created_at: utc_now_micros(),
    };

    let conv = state.store.create_group_conversation(&proposed).await?;

    for &member_id in &conv.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: conv.clone(),
            },
        );
    }

    Ok((StatusCode::CREATED, Json(conv)))
}

#[derive(Debug, Deserialize)]
struct UpdateConversationRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    share_history_with_new_members: Option<bool>,
}

async fn update_conversation(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<UpdateConversationRequest>,
) -> Result<Json<Conversation>, AppError> {
    if req.name.is_none() && req.share_history_with_new_members.is_none() {
        return Err(AppError::BadRequest(
            "at least one of name or share_history_with_new_members must be provided".into(),
        ));
    }

    let conv = state
        .store
        .get_conversation(conversation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    if !conv.has_member(auth.user.id) {
        return Err(AppError::Forbidden(
            "you are not a member of this conversation".into(),
        ));
    }
    if conv.kind != ConversationKind::Group {
        return Err(AppError::BadRequest(
            "only group conversations can be updated".into(),
        ));
    }
    if conv.creator_id != Some(auth.user.id) {
        return Err(AppError::Forbidden(
            "only the group owner can update this conversation".into(),
        ));
    }

    let new_name = req
        .name
        .as_deref()
        .map(normalize_group_name)
        .transpose()
        .map_err(AppError::BadRequest)?;

    let updated = state
        .store
        .update_conversation(
            conversation_id,
            auth.user.id,
            new_name.as_deref(),
            req.share_history_with_new_members,
        )
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    for &member_id in &updated.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: updated.clone(),
            },
        );
    }

    Ok(Json(updated))
}

#[derive(Debug, Deserialize)]
struct AddMemberRequest {
    #[serde(default)]
    user_id: Option<Uuid>,
    #[serde(default)]
    username: Option<String>,
}

async fn add_conversation_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<Conversation>, AppError> {
    let conv = state
        .store
        .get_conversation(conversation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    if !conv.has_member(auth.user.id) {
        return Err(AppError::Forbidden(
            "you are not a member of this conversation".into(),
        ));
    }
    if conv.kind != ConversationKind::Group {
        return Err(AppError::BadRequest(
            "cannot add members to a direct conversation".into(),
        ));
    }
    if conv.creator_id != Some(auth.user.id) {
        return Err(AppError::Forbidden(
            "only the group owner can add members".into(),
        ));
    }

    let target = match (req.user_id, req.username) {
        (Some(id), maybe_raw_name) => {
            let user = state
                .store
                .get_user_by_id(id)
                .await?
                .ok_or_else(|| AppError::NotFound("user not found".into()))?;
            if let Some(raw_name) = maybe_raw_name {
                let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
                if user.username != name {
                    return Err(AppError::BadRequest(
                        "user_id and username refer to different users".into(),
                    ));
                }
            }
            user
        }
        (None, Some(raw_name)) => {
            let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
            state
                .store
                .get_user_by_username(&name)
                .await?
                .ok_or_else(|| AppError::NotFound(format!("user '{name}' not found")))?
        }
        (None, None) => {
            return Err(AppError::BadRequest(
                "either user_id or username is required".into(),
            ));
        }
    };

    let updated = state
        .store
        .add_conversation_member(conversation_id, auth.user.id, target.id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    for &member_id in &updated.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: updated.clone(),
            },
        );
    }

    Ok(Json(updated))
}

async fn remove_conversation_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((conversation_id, target_user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Conversation>, AppError> {
    let conv = state
        .store
        .get_conversation(conversation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    if !conv.has_member(auth.user.id) {
        return Err(AppError::Forbidden(
            "you are not a member of this conversation".into(),
        ));
    }
    if conv.kind != ConversationKind::Group {
        return Err(AppError::BadRequest(
            "cannot remove members from a direct conversation".into(),
        ));
    }

    let is_owner = conv.creator_id == Some(auth.user.id);
    let is_self = target_user_id == auth.user.id;
    if !is_owner && !is_self {
        return Err(AppError::Forbidden(
            "only the group owner can remove other members".into(),
        ));
    }
    if !conv.has_member(target_user_id) {
        return Err(AppError::NotFound(
            "user is not a member of this conversation".into(),
        ));
    }

    let updated = state
        .store
        .remove_conversation_member(conversation_id, auth.user.id, target_user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    for &member_id in &updated.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: updated.clone(),
            },
        );
    }
    state.hub.send_to_user(
        target_user_id,
        ServerWsMessage::ConversationRemoved { conversation_id },
    );

    Ok(Json(updated))
}

#[derive(Debug, Deserialize)]
struct MessagesQuery {
    #[serde(default)]
    after_seq: Option<i64>,
    #[serde(default)]
    before_seq: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MessagesListResponse {
    pub messages: Vec<Message>,
    #[serde(default)]
    pub has_more: bool,
}

async fn list_conversation_messages(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Query(query): Query<MessagesQuery>,
) -> Result<Json<MessagesListResponse>, AppError> {
    if query.after_seq.is_some() && query.before_seq.is_some() {
        return Err(AppError::BadRequest(
            "cannot specify both after_seq and before_seq".into(),
        ));
    }
    if let Some(after) = query.after_seq
        && after < 0
    {
        return Err(AppError::BadRequest(
            "after_seq must be non-negative".into(),
        ));
    }
    if let Some(before) = query.before_seq
        && before < 0
    {
        return Err(AppError::BadRequest(
            "before_seq must be non-negative".into(),
        ));
    }
    if query.limit == Some(0) {
        return Err(AppError::BadRequest("limit must be at least 1".into()));
    }

    let conv = state
        .store
        .get_conversation(conversation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    if !conv.has_member(auth.user.id) {
        return Err(AppError::Forbidden(
            "you are not a member of this conversation".into(),
        ));
    }

    let limit = query
        .limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .min(MAX_HISTORY_LIMIT);

    let (mut messages, has_more) = if let Some(before_seq) = query.before_seq {
        let mut fetched = state
            .store
            .list_messages_before_for_user(conversation_id, auth.user.id, before_seq, limit + 1)
            .await?;
        let more = fetched.len() > limit;
        if more {
            let excess = fetched.len() - limit;
            fetched.drain(0..excess);
        }
        (fetched, more)
    } else {
        let after_seq = query.after_seq.unwrap_or(0);
        let mut fetched = state
            .store
            .list_messages_for_user(conversation_id, auth.user.id, after_seq, limit + 1)
            .await?;
        let more = fetched.len() > limit;
        if more {
            fetched.truncate(limit);
        }
        (fetched, more)
    };

    // Ensure consistent ascending sequence order in the response.
    messages.sort_by_key(|m| m.seq);

    Ok(Json(MessagesListResponse { messages, has_more }))
}

#[derive(Debug, Deserialize)]
struct MarkReadRequest {
    seq: i64,
}

async fn mark_conversation_read_http(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<MarkReadRequest>,
) -> Result<Json<ReadCursor>, AppError> {
    let cursor = state
        .mark_conversation_read(auth.user.id, conversation_id, req.seq)
        .await?;
    Ok(Json(cursor))
}

#[derive(Debug, Deserialize)]
pub struct SendMessageInput {
    #[serde(default)]
    pub recipient_id: Option<Uuid>,
    #[serde(default)]
    pub conversation_id: Option<Uuid>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub client_msg_id: Option<String>,
    #[serde(default)]
    pub attachment_id: Option<Uuid>,
}

async fn send_message_http(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(input): Json<SendMessageInput>,
) -> Result<(StatusCode, Json<Message>), AppError> {
    let message = state.send_direct_message(auth.user.id, input).await?;
    Ok((StatusCode::CREATED, Json(message)))
}

/// Losslessly stores raw image bytes (PNG, JPEG, GIF, or WebP verified by magic
/// bytes, up to 10 MiB) in PostgreSQL and mirrors them 1-for-1 into `db-engine`.
async fn upload_conversation_image(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<AttachmentMeta>), AppError> {
    state.check_attachment_rate_limit(auth.user.id)?;

    let conv = state
        .store
        .get_conversation(conversation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;
    if !conv.has_member(auth.user.id) {
        return Err(AppError::Forbidden(
            "you are not a member of this conversation".into(),
        ));
    }

    if body.is_empty() {
        return Err(AppError::BadRequest("image payload cannot be empty".into()));
    }
    if body.len() > MAX_IMAGE_BYTES {
        return Err(AppError::BadRequest(format!(
            "image exceeds maximum size of {MAX_IMAGE_BYTES} bytes"
        )));
    }

    let detected_type = detect_image_content_type(&body).ok_or_else(|| {
        AppError::BadRequest(
            "unsupported or invalid image format; supported formats: PNG, JPEG, GIF, WebP".into(),
        )
    })?;

    state.acquire_attachment_rate_limit_slot(auth.user.id)?;

    let raw_filename = headers
        .get(&HEADER_X_FILENAME)
        .and_then(|v| v.to_str().ok());
    let filename = sanitize_attachment_filename(raw_filename, detected_type);
    let data = body.to_vec();
    let sha256 = sha256_hex(&data);
    let byte_size = i64::try_from(data.len())
        .map_err(|_| AppError::BadRequest("image size overflow".into()))?;

    let meta = AttachmentMeta {
        id: Uuid::new_v4(),
        conversation_id,
        uploader_id: auth.user.id,
        content_type: detected_type.to_string(),
        filename,
        byte_size,
        sha256,
        created_at: utc_now_micros(),
    };

    let created = state
        .store
        .create_attachment_with_quota(
            Attachment { meta, data },
            state.max_total_attachment_bytes,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// Streams exact stored image bytes back to authorized conversation members with
/// SHA-256 verification headers and strict sandboxed content headers.
async fn download_attachment(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(attachment_id): Path<Uuid>,
) -> Result<Response, AppError> {
    let meta = state
        .store
        .get_attachment_meta(attachment_id)
        .await?
        .ok_or_else(|| AppError::NotFound("attachment not found".into()))?;

    let conv = state
        .store
        .get_conversation(meta.conversation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;
    if !conv.has_member(auth.user.id) {
        return Err(AppError::Forbidden(
            "you are not a member of this conversation".into(),
        ));
    }

    let visible_from_seq = state
        .store
        .get_member_visible_from_seq(meta.conversation_id, auth.user.id)
        .await?
        .ok_or_else(|| {
            AppError::Forbidden("you are not a member of this conversation".into())
        })?;
    match state
        .store
        .get_attachment_max_message_seq(meta.conversation_id, attachment_id)
        .await?
    {
        Some(msg_seq) => {
            if msg_seq <= visible_from_seq {
                return Err(AppError::Forbidden(
                    "you do not have access to attachments sent before you joined".into(),
                ));
            }
        }
        None => {
            if meta.uploader_id != auth.user.id {
                return Err(AppError::Forbidden(
                    "you do not have permission to download this attachment".into(),
                ));
            }
        }
    }

    let attachment = state
        .store
        .get_attachment(attachment_id)
        .await?
        .ok_or_else(|| AppError::NotFound("attachment not found".into()))?;

    if sha256_hex(&attachment.data) != attachment.meta.sha256 {
        return Err(AppError::Internal(
            "attachment integrity check failed".into(),
        ));
    }

    let ascii_name: String = attachment
        .meta
        .filename
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!("inline; filename=\"{ascii_name}\"");
    let etag = format!("\"{}\"", attachment.meta.sha256);

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, &attachment.meta.content_type)
        .header(CONTENT_LENGTH, attachment.data.len().to_string())
        .header(CONTENT_DISPOSITION, disposition)
        .header(ETAG, etag)
        .header(HEADER_X_CONTENT_SHA256, &attachment.meta.sha256)
        .header(CACHE_CONTROL, "private, no-store")
        .header(CONTENT_SECURITY_POLICY, "default-src 'none'; sandbox")
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(attachment.data))
        .map_err(|e| AppError::Internal(format!("failed to build attachment response: {e}")))?;
    // Ensure security middleware preserves the sandbox CSP & cache-control headers.
    resp.headers_mut()
        .insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    Ok(resp)
}

async fn get_storage_validation(
    State(state): State<AppState>,
    _admin: AdminAuth,
) -> Json<ValidationStats> {
    Json(state.store.validation_stats())
}

async fn run_storage_audit(
    State(state): State<AppState>,
    _admin: AdminAuth,
) -> Result<Json<AuditReport>, AppError> {
    let report = state.store.run_full_audit().await?;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_token_eq_compares_sha256_digests() {
        assert!(constant_time_token_eq("secret-admin-token", "secret-admin-token"));
        assert!(!constant_time_token_eq("secret-admin-token", "secret-admin-tokeN"));
        assert!(!constant_time_token_eq("short", "much-longer-token"));
        assert!(!constant_time_token_eq("", "non-empty"));
        assert!(constant_time_token_eq("", ""));
    }

    #[test]
    fn auth_and_ticket_debug_impls_redact_secrets() {
        let user = User {
            id: Uuid::new_v4(),
            username: "alice".into(),
            created_at: utc_now_micros(),
        };
        let auth_resp = AuthResponse {
            user,
            token: "raw-super-secret-bearer-token".into(),
        };
        let auth_dbg = format!("{auth_resp:?}");
        assert!(!auth_dbg.contains("raw-super-secret-bearer-token"));
        assert!(auth_dbg.contains("[REDACTED]"));

        let ticket_resp = WsTicketResponse {
            ticket: "raw-super-secret-ws-ticket".into(),
            expires_in_seconds: 30,
        };
        let ticket_dbg = format!("{ticket_resp:?}");
        assert!(!ticket_dbg.contains("raw-super-secret-ws-ticket"));
        assert!(ticket_dbg.contains("[REDACTED]"));

        let query = ws::WsQuery {
            ticket: Some("raw-query-ticket-secret".into()),
        };
        let query_dbg = format!("{query:?}");
        assert!(!query_dbg.contains("raw-query-ticket-secret"));
        assert!(query_dbg.contains("[REDACTED]"));
    }
}

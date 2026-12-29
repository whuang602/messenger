use axum::Json;
use axum::extract::{Path, State};
use axum::http::header::{SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto;
use crate::error::AppError;
use crate::models::{
    Session, SessionInfo, User, normalize_username, sanitize_user_agent, utc_now_micros,
};

use super::state::{
    AppState, AuthContext, ClientIp, HEADER_X_AUTH_MODE, SESSION_COOKIE_NAME, WS_TICKET_TTL,
    constant_time_token_eq,
};

/// Default absolute session lifetime in days.
pub const SESSION_TTL_DAYS: i64 = 30;
const SESSION_COOKIE_MAX_AGE_SECS: i64 = SESSION_TTL_DAYS * 86_400;

fn build_session_cookie(raw_token: &str, secure_cookies: bool) -> HeaderValue {
    let secure = if secure_cookies { "; Secure" } else { "" };
    let val = format!(
        "{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_COOKIE_MAX_AGE_SECS}{secure}"
    );
    HeaderValue::from_str(&val).expect("valid session Set-Cookie header")
}

fn build_clear_session_cookie(secure_cookies: bool) -> HeaderValue {
    let secure = if secure_cookies { "; Secure" } else { "" };
    let val = format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}"
    );
    HeaderValue::from_str(&val).expect("valid clear Set-Cookie header")
}

fn wants_cookie_only_response(headers: &HeaderMap) -> bool {
    headers
        .get(&HEADER_X_AUTH_MODE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cookie"))
}

fn extract_user_agent(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
    sanitize_user_agent(raw)
}

#[derive(Debug, Serialize)]
pub(super) struct HealthResponse {
    status: &'static str,
    postgres: &'static str,
    custom_db_file_bytes: Option<u64>,
    online_users: usize,
    tls: bool,
    encryption_at_rest: bool,
    registration_mode: &'static str,
}

pub(super) async fn health(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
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
pub(super) struct AuthRequest {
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
pub(super) struct RegisterRequest {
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

/// Cookie-mode auth response omitting the raw session token from the JSON body.
#[derive(Debug, Serialize)]
struct CookieAuthResponse {
    user: User,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionsListResponse {
    pub sessions: Vec<SessionInfo>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct LogoutAllRequest {
    #[serde(default)]
    keep_current: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LogoutAllResponse {
    pub revoked_sessions: usize,
}

#[derive(Deserialize)]
pub(super) struct ChangePasswordRequest {
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    current_password: zeroize::Zeroizing<String>,
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    new_password: zeroize::Zeroizing<String>,
    #[serde(default)]
    keep_current_session: Option<bool>,
}

impl std::fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangePasswordRequest")
            .field("current_password", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .field("keep_current_session", &self.keep_current_session)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
pub struct ChangePasswordResponse {
    pub revoked_sessions: usize,
    pub session_rotated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl std::fmt::Debug for ChangePasswordResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangePasswordResponse")
            .field("revoked_sessions", &self.revoked_sessions)
            .field("session_rotated", &self.session_rotated)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn auth_response_with_cookie(
    status: StatusCode,
    user: User,
    raw_token: String,
    secure_cookies: bool,
    cookie_only: bool,
) -> Response {
    let cookie = build_session_cookie(&raw_token, secure_cookies);
    let mut resp = if cookie_only {
        (status, Json(CookieAuthResponse { user })).into_response()
    } else {
        (
            status,
            Json(AuthResponse {
                user,
                token: raw_token,
            }),
        )
            .into_response()
    };
    resp.headers_mut().append(SET_COOKIE, cookie);
    resp
}

pub(super) async fn register_user(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Response, AppError> {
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
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&raw_token),
        user_id: user.id,
        user_agent: extract_user_agent(&headers),
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(SESSION_TTL_DAYS)),
    };
    state.store.create_session(&session).await?;

    Ok(auth_response_with_cookie(
        StatusCode::CREATED,
        user,
        raw_token,
        state.secure_cookies,
        wants_cookie_only_response(&headers),
    ))
}

pub(super) async fn login_user(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<AuthRequest>,
) -> Result<Response, AppError> {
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

    let creds = maybe_creds.expect("verified login implies user credentials exist");
    let expected_password_hash = creds
        .password_hash
        .expect("verified login implies password hash exists");
    let user = creds.user;

    let now = utc_now_micros();
    let raw_token = crypto::generate_session_token();
    let session = Session {
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&raw_token),
        user_id: user.id,
        user_agent: extract_user_agent(&headers),
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(SESSION_TTL_DAYS)),
    };
    let inserted = match state
        .store
        .create_session_if_password_hash_matches(&session, &expected_password_hash)
        .await
    {
        Ok(inserted) => inserted,
        Err(err) => {
            attempt_guard.cancel();
            return Err(err.into());
        }
    };
    if !inserted {
        drop(attempt_guard);
        return Err(AppError::Unauthorized(
            "invalid username or password".into(),
        ));
    }

    attempt_guard.mark_succeeded();

    Ok(auth_response_with_cookie(
        StatusCode::OK,
        user,
        raw_token,
        state.secure_cookies,
        wants_cookie_only_response(&headers),
    ))
}

pub(super) async fn logout_user(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Response, AppError> {
    state
        .store
        .delete_session(auth.user.id, &auth.token_hash)
        .await?;
    state.hub.disconnect_session(auth.user.id, &auth.token_hash);
    state.prune_ws_tickets_for_session(&auth.token_hash);

    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut()
        .append(SET_COOKIE, build_clear_session_cookie(state.secure_cookies));
    Ok(resp)
}

pub(super) async fn list_sessions(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<SessionsListResponse>, AppError> {
    let now = utc_now_micros();
    let sessions = state
        .store
        .list_user_sessions(auth.user.id)
        .await?
        .into_iter()
        .filter(|s| !state.session_is_expired(s, now))
        .map(|s| s.to_info(&auth.token_hash))
        .collect();
    Ok(Json(SessionsListResponse { sessions }))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevokeSessionResponse {
    pub revoked_current: bool,
}

pub(super) async fn revoke_session(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(session_id): Path<Uuid>,
) -> Result<Response, AppError> {
    let Some(revoked_token_hash) = state
        .store
        .delete_session_by_id(auth.user.id, session_id)
        .await?
    else {
        return Err(AppError::NotFound("session not found".into()));
    };

    state
        .hub
        .disconnect_session(auth.user.id, &revoked_token_hash);
    state.prune_ws_tickets_for_session(&revoked_token_hash);

    let revoked_current =
        session_id == auth.session_id || revoked_token_hash == auth.token_hash;
    let mut resp = (
        StatusCode::OK,
        Json(RevokeSessionResponse { revoked_current }),
    )
        .into_response();
    if revoked_current {
        resp.headers_mut()
            .append(SET_COOKIE, build_clear_session_cookie(state.secure_cookies));
    }
    Ok(resp)
}

pub(super) async fn logout_all(
    State(state): State<AppState>,
    auth: AuthContext,
    body: Option<Json<LogoutAllRequest>>,
) -> Result<Response, AppError> {
    let keep_current = body.map(|Json(r)| r.keep_current).unwrap_or(false);
    let except_hash = if keep_current {
        Some(auth.token_hash.as_str())
    } else {
        None
    };

    let deleted_tokens = state
        .store
        .delete_user_sessions(auth.user.id, except_hash)
        .await?;

    if keep_current {
        state
            .hub
            .disconnect_user_except_session(auth.user.id, &auth.token_hash);
        state
            .prune_ws_tickets_for_user(auth.user.id, Some(&auth.token_hash));
        Ok(Json(LogoutAllResponse {
            revoked_sessions: deleted_tokens.len(),
        })
        .into_response())
    } else {
        state.hub.disconnect_user(auth.user.id);
        state.prune_ws_tickets_for_user(auth.user.id, None);
        let mut resp = Json(LogoutAllResponse {
            revoked_sessions: deleted_tokens.len(),
        })
        .into_response();
        resp.headers_mut()
            .append(SET_COOKIE, build_clear_session_cookie(state.secure_cookies));
        Ok(resp)
    }
}

pub(super) async fn change_password(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    auth: AuthContext,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Response, AppError> {
    if req.current_password.is_empty() {
        return Err(AppError::BadRequest("current password is required".into()));
    }
    if req.current_password.len() > crypto::MAX_PASSWORD_LEN {
        return Err(AppError::BadRequest(format!(
            "current password must be at most {} bytes",
            crypto::MAX_PASSWORD_LEN
        )));
    }
    crypto::validate_password(&req.new_password).map_err(AppError::BadRequest)?;
    if *req.new_password == *req.current_password {
        return Err(AppError::BadRequest(
            "new password must be different from current password".into(),
        ));
    }

    let keep_current_session = req.keep_current_session.unwrap_or(true);
    let attempt_guard = state.reserve_login_attempt(client_ip, &auth.user.username)?;

    let maybe_creds = match state
        .store
        .get_user_credentials_by_username(&auth.user.username)
        .await
    {
        Ok(creds) => creds,
        Err(err) => {
            attempt_guard.cancel();
            return Err(err.into());
        }
    };
    let verify_permit = match state.acquire_argon2_login_permit().await {
        Ok(permit) => permit,
        Err(err) => {
            attempt_guard.cancel();
            return Err(err);
        }
    };

    let current_password = req.current_password;
    let hash_opt = maybe_creds.as_ref().and_then(|c| c.password_hash.clone());
    let verified = match tokio::task::spawn_blocking(move || {
        let _permit = verify_permit;
        match hash_opt {
            Some(hash) => crypto::verify_password(&current_password, &hash),
            None => {
                crypto::dummy_verify_password(&current_password);
                false
            }
        }
    })
    .await
    {
        Ok(v) => v,
        Err(e) => {
            attempt_guard.cancel();
            return Err(AppError::Internal(format!(
                "password verification task failed: {e}"
            )));
        }
    };

    if !verified {
        drop(attempt_guard);
        return Err(AppError::InvalidCurrentPassword(
            "current password is incorrect".into(),
        ));
    }

    let expected_password_hash = maybe_creds
        .and_then(|c| c.password_hash)
        .expect("verified password change implies password hash exists");

    let hash_permit = match state.acquire_argon2_register_permit().await {
        Ok(permit) => permit,
        Err(err) => {
            attempt_guard.cancel();
            return Err(err);
        }
    };
    let new_password = req.new_password;
    let new_password_hash = match tokio::task::spawn_blocking(move || {
        let _permit = hash_permit;
        crypto::hash_password(&new_password)
    })
    .await
    {
        Ok(Ok(hash)) => hash,
        Ok(Err(err)) => {
            attempt_guard.cancel();
            return Err(AppError::Internal(err));
        }
        Err(e) => {
            attempt_guard.cancel();
            return Err(AppError::Internal(format!(
                "password hashing task failed: {e}"
            )));
        }
    };

    let now = utc_now_micros();
    let idle_cutoff = state.session_idle_cutoff(now);

    if keep_current_session {
        let new_raw_token = crypto::generate_session_token();
        let new_token_hash = crypto::hash_session_token(&new_raw_token);
        let rotated_session = Session {
            id: Uuid::new_v4(),
            token: new_token_hash.clone(),
            user_id: auth.user.id,
            user_agent: extract_user_agent(&headers),
            created_at: now,
            last_seen_at: now,
            expires_at: Some(now + time::Duration::days(SESSION_TTL_DAYS)),
        };

        let revoked_count = match state
            .store
            .change_password_and_rotate_sessions(
                auth.user.id,
                &auth.token_hash,
                &expected_password_hash,
                new_password_hash,
                Some(&rotated_session),
                now,
                idle_cutoff,
            )
            .await
        {
            Ok(Some(count)) => count,
            Ok(None) => {
                attempt_guard.cancel();
                return Err(AppError::Unauthorized("invalid or expired token".into()));
            }
            Err(err) => {
                attempt_guard.cancel();
                return Err(err.into());
            }
        };

        attempt_guard.mark_succeeded();

        state
            .hub
            .disconnect_user_except_session(auth.user.id, &new_token_hash);
        state
            .prune_ws_tickets_for_user(auth.user.id, Some(&new_token_hash));

        let cookie_only = wants_cookie_only_response(&headers);
        let cookie = build_session_cookie(&new_raw_token, state.secure_cookies);
        let mut resp = Json(ChangePasswordResponse {
            revoked_sessions: usize::try_from(revoked_count).unwrap_or(usize::MAX),
            session_rotated: true,
            token: if cookie_only {
                None
            } else {
                Some(new_raw_token)
            },
        })
        .into_response();
        resp.headers_mut().append(SET_COOKIE, cookie);
        Ok(resp)
    } else {
        let revoked_count = match state
            .store
            .change_password_and_rotate_sessions(
                auth.user.id,
                &auth.token_hash,
                &expected_password_hash,
                new_password_hash,
                None,
                now,
                idle_cutoff,
            )
            .await
        {
            Ok(Some(count)) => count,
            Ok(None) => {
                attempt_guard.cancel();
                return Err(AppError::Unauthorized("invalid or expired token".into()));
            }
            Err(err) => {
                attempt_guard.cancel();
                return Err(err.into());
            }
        };

        attempt_guard.mark_succeeded();

        state.hub.disconnect_user(auth.user.id);
        state.prune_ws_tickets_for_user(auth.user.id, None);

        let mut resp = Json(ChangePasswordResponse {
            revoked_sessions: usize::try_from(revoked_count).unwrap_or(usize::MAX),
            session_rotated: false,
            token: None,
        })
        .into_response();
        resp.headers_mut()
            .append(SET_COOKIE, build_clear_session_cookie(state.secure_cookies));
        Ok(resp)
    }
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

pub(super) async fn create_ws_ticket(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Json<WsTicketResponse> {
    let ticket = state.issue_ws_ticket(auth.user, auth.token_hash);
    Json(WsTicketResponse {
        ticket,
        expires_in_seconds: WS_TICKET_TTL.as_secs(),
    })
}

pub(super) async fn get_me(auth: AuthContext) -> Json<User> {
    Json(auth.user)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UsersListResponse {
    pub users: Vec<User>,
}

pub(super) async fn list_users(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> Result<Json<UsersListResponse>, AppError> {
    let users = state.store.list_users().await?;
    Ok(Json(UsersListResponse { users }))
}

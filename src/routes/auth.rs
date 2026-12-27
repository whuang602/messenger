use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto;
use crate::error::AppError;
use crate::models::{Session, User, normalize_username, utc_now_micros};

use super::state::{AppState, AuthContext, ClientIp, WS_TICKET_TTL, constant_time_token_eq};

/// Default session lifetime in days.
pub const SESSION_TTL_DAYS: i64 = 30;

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

pub(super) async fn register_user(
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

pub(super) async fn login_user(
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

pub(super) async fn logout_user(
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

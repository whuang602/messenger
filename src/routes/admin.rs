use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::normalize_username;
use crate::storage::{AuditReport, ReencryptReport, ValidationStats};

use super::extractors::extract_bearer_token;
use super::state::{AppState, constant_time_token_eq};

pub const DEFAULT_REENCRYPT_MAX_MESSAGES: usize = 500;
pub const MAX_REENCRYPT_MAX_MESSAGES: usize = 2_000;
pub const DEFAULT_REENCRYPT_MAX_ATTACHMENTS: usize = 50;
pub const MAX_REENCRYPT_MAX_ATTACHMENTS: usize = 200;

pub struct AdminAuth;

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let expected = state.admin_token.as_deref().ok_or_else(|| {
            AppError::ServiceUnavailable(
                "admin endpoints disabled; set ADMIN_TOKEN".into(),
            )
        })?;
        let provided = extract_bearer_token(&parts.headers)?
            .ok_or_else(|| AppError::Unauthorized("missing Authorization: Bearer <token>".into()))?;
        if !constant_time_token_eq(expected, &provided) {
            return Err(AppError::Unauthorized("invalid admin token".into()));
        }
        Ok(AdminAuth)
    }
}

pub(super) async fn get_storage_validation(
    State(state): State<AppState>,
    _admin: AdminAuth,
) -> Json<ValidationStats> {
    Json(state.store.validation_stats())
}

pub(super) async fn run_storage_audit(
    State(state): State<AppState>,
    _admin: AdminAuth,
) -> Result<Json<AuditReport>, AppError> {
    let report = state.store.run_full_audit().await?;
    Ok(Json(report))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReencryptRequest {
    pub max_messages: Option<usize>,
    pub max_attachments: Option<usize>,
}

/// Re-encrypts a bounded batch of messages and attachments under the active at-rest key ID,
/// mirroring every updated row 1-for-1 into `db-engine`.
pub(super) async fn run_storage_reencrypt(
    State(state): State<AppState>,
    _admin: AdminAuth,
    body: Bytes,
) -> Result<Json<ReencryptReport>, AppError> {
    if !state.store.encryption_enabled() {
        return Err(AppError::ServiceUnavailable(
            "encryption at rest is not configured; set DATA_ENCRYPTION_KEYS or DATA_ENCRYPTION_KEY"
                .into(),
        ));
    }
    let req: ReencryptRequest = if body.iter().all(u8::is_ascii_whitespace) {
        ReencryptRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| AppError::BadRequest(format!("invalid reencrypt request body: {e}")))?
    };
    let max_messages = req
        .max_messages
        .unwrap_or(DEFAULT_REENCRYPT_MAX_MESSAGES)
        .min(MAX_REENCRYPT_MAX_MESSAGES);
    let max_attachments = req
        .max_attachments
        .unwrap_or(DEFAULT_REENCRYPT_MAX_ATTACHMENTS)
        .min(MAX_REENCRYPT_MAX_ATTACHMENTS);

    let report = state
        .store
        .reencrypt_at_rest_batch(max_messages, max_attachments)
        .await?;
    Ok(Json(report))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminRevokeSessionsResponse {
    pub user_id: Uuid,
    pub revoked_sessions: usize,
    pub disconnected_ws: usize,
}

/// Revokes all active sessions and disconnects all WebSockets for a target user
/// (identified by UUID or username, with optional leading `@`).
pub(super) async fn revoke_user_sessions(
    State(state): State<AppState>,
    _admin: AdminAuth,
    Path(target): Path<String>,
) -> Result<Json<AdminRevokeSessionsResponse>, AppError> {
    let trimmed = target.trim();
    let user = if trimmed.len() == 36
        && let Ok(user_id) = Uuid::parse_str(trimmed)
    {
        state.store.get_user_by_id(user_id).await?
    } else if let Some(handle) = trimmed.strip_prefix('@') {
        let normalized = normalize_username(handle).map_err(AppError::BadRequest)?;
        state.store.get_user_by_username(&normalized).await?
    } else {
        let normalized = normalize_username(trimmed).map_err(AppError::BadRequest)?;
        match state.store.get_user_by_username(&normalized).await? {
            Some(user) => Some(user),
            None => match Uuid::parse_str(trimmed) {
                Ok(user_id) => state.store.get_user_by_id(user_id).await?,
                Err(_) => None,
            },
        }
    }
    .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    let deleted_tokens = state.store.delete_user_sessions(user.id, None).await?;
    let disconnected_ws = state.hub.disconnect_user(user.id);
    state.prune_ws_tickets_for_user(user.id, None);

    Ok(Json(AdminRevokeSessionsResponse {
        user_id: user.id,
        revoked_sessions: deleted_tokens.len(),
        disconnected_ws,
    }))
}

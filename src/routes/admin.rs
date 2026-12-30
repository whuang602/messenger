use axum::Json;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::normalize_username;
use crate::storage::{AuditReport, ValidationStats};

use super::extractors::extract_bearer_token;
use super::state::{AppState, constant_time_token_eq};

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

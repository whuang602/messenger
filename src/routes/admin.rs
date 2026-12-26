use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;

use crate::error::AppError;
use crate::storage::{AuditReport, ValidationStats};

use super::state::{AppState, constant_time_token_eq, extract_bearer_token};

pub struct AdminAuth;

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

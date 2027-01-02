use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

use crate::storage::StorageError;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    InvalidCurrentPassword(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{0}")]
    E2eeRequired(String),

    #[error("{0}")]
    TooManyRequests(String),

    #[error("{0}")]
    RequestTimeout(String),

    #[error("{0}")]
    ServiceUnavailable(String),

    #[error("{0}")]
    InsufficientStorage(String),

    #[error("internal server error")]
    Internal(String),
}

impl From<StorageError> for AppError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::AlreadyExists(msg) | StorageError::Conflict(msg) => {
                AppError::Conflict(msg)
            }
            StorageError::E2eeRequired(msg) => AppError::E2eeRequired(msg),
            StorageError::NotFound(msg) => AppError::NotFound(msg),
            StorageError::InvalidInput(msg) => AppError::BadRequest(msg),
            StorageError::Forbidden(msg) => AppError::Forbidden(msg),
            StorageError::InsufficientStorage(msg) => AppError::InsufficientStorage(msg),
            StorageError::Busy(msg) => AppError::ServiceUnavailable(msg),
            other => {
                tracing::error!(error = %other, "storage error");
                AppError::Internal(other.to_string())
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: ErrorPayload,
}

#[derive(Debug, Serialize)]
struct ErrorPayload {
    code: &'static str,
    message: String,
}

impl AppError {
    pub fn code(&self) -> &'static str {
        match self {
            AppError::BadRequest(_) => "bad_request",
            AppError::Unauthorized(_) => "unauthorized",
            AppError::Forbidden(_) => "forbidden",
            AppError::InvalidCurrentPassword(_) => "invalid_current_password",
            AppError::NotFound(_) => "not_found",
            AppError::Conflict(_) => "conflict",
            AppError::E2eeRequired(_) => "e2ee_required",
            AppError::TooManyRequests(_) => "too_many_requests",
            AppError::RequestTimeout(_) => "request_timeout",
            AppError::ServiceUnavailable(_) => "service_unavailable",
            AppError::InsufficientStorage(_) => "insufficient_storage",
            AppError::Internal(_) => "internal_error",
        }
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AppError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            AppError::Forbidden(_) => StatusCode::FORBIDDEN,
            AppError::InvalidCurrentPassword(_) => StatusCode::FORBIDDEN,
            AppError::NotFound(_) => StatusCode::NOT_FOUND,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::E2eeRequired(_) => StatusCode::CONFLICT,
            AppError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            AppError::RequestTimeout(_) => StatusCode::REQUEST_TIMEOUT,
            AppError::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            AppError::InsufficientStorage(_) => StatusCode::INSUFFICIENT_STORAGE,
            AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Returns a safe, client-facing error message without leaking internal diagnostics.
    pub fn client_message(&self) -> String {
        match self {
            AppError::Internal(_) => "internal server error".into(),
            other => other.to_string(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if let AppError::Internal(ref detail) = self {
            tracing::error!(detail = %detail, "returning sanitized internal server error");
        }
        let status = self.status_code();
        let body = ErrorBody {
            error: ErrorPayload {
                code: self.code(),
                message: self.client_message(),
            },
        };
        (status, Json(body)).into_response()
    }
}

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    ETAG, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::{
    Attachment, AttachmentMeta, MAX_ENCRYPTED_BLOB_BYTES, MAX_IMAGE_BYTES,
    MIN_ENCRYPTED_BLOB_BYTES, detect_image_content_type, sanitize_attachment_filename, sha256_hex,
    utc_now_micros,
};

use super::state::{AppState, AuthContext};
use super::{HEADER_X_CONTENT_SHA256, HEADER_X_FILENAME};

/// Losslessly stores raw image bytes (PNG, JPEG, GIF, or WebP verified by magic
/// bytes, up to 10 MiB) in PostgreSQL and mirrors them 1-for-1 into `db-engine`.
pub(super) async fn upload_conversation_image(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<AttachmentMeta>), AppError> {
    state.check_attachment_rate_limit(auth.user.id)?;

    let conv = state
        .require_conversation_member(conversation_id, auth.user.id)
        .await?;
    if conv.current_e2ee_epoch > 0 {
        return Err(AppError::E2eeRequired(
            "this conversation has end-to-end encryption enabled; upload encrypted blobs via /blobs instead".into(),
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

/// Stores an opaque client-encrypted attachment blob (`16..=MAX_ENCRYPTED_BLOB_BYTES`)
/// without raster magic-byte sniffing, using generic placeholder metadata
/// (`application/octet-stream`, `encrypted.bin`) so plaintext filenames and MIME types
/// never reach the server.
pub(super) async fn upload_conversation_blob(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    body: Bytes,
) -> Result<(StatusCode, Json<AttachmentMeta>), AppError> {
    state.check_attachment_rate_limit(auth.user.id)?;

    state
        .require_conversation_member(conversation_id, auth.user.id)
        .await?;

    if body.len() < MIN_ENCRYPTED_BLOB_BYTES {
        return Err(AppError::BadRequest(format!(
            "encrypted blob must be at least {MIN_ENCRYPTED_BLOB_BYTES} bytes"
        )));
    }
    if body.len() > MAX_ENCRYPTED_BLOB_BYTES {
        return Err(AppError::BadRequest(format!(
            "encrypted blob exceeds maximum size of {MAX_ENCRYPTED_BLOB_BYTES} bytes"
        )));
    }

    state.acquire_attachment_rate_limit_slot(auth.user.id)?;

    let data = body.to_vec();
    let sha256 = sha256_hex(&data);
    let byte_size = i64::try_from(data.len())
        .map_err(|_| AppError::BadRequest("blob size overflow".into()))?;

    let meta = AttachmentMeta {
        id: Uuid::new_v4(),
        conversation_id,
        uploader_id: auth.user.id,
        content_type: "application/octet-stream".to_string(),
        filename: "encrypted.bin".to_string(),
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

/// Streams exact stored attachment bytes back to authorized conversation members with
/// SHA-256 verification headers and strict sandboxed content headers.
pub(super) async fn download_attachment(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(attachment_id): Path<Uuid>,
) -> Result<Response, AppError> {
    let meta = state
        .store
        .get_attachment_meta(attachment_id)
        .await?
        .ok_or_else(|| AppError::NotFound("attachment not found".into()))?;

    state
        .require_conversation_member(meta.conversation_id, auth.user.id)
        .await?;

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
    let disposition = if attachment.meta.content_type == "application/octet-stream" {
        format!("attachment; filename=\"{ascii_name}\"")
    } else {
        format!("inline; filename=\"{ascii_name}\"")
    };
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

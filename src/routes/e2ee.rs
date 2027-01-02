use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::models::{
    ConversationKeyEnvelope, MAX_E2EE_BUNDLE_BATCH_USERS, MAX_ENVELOPES_PER_REQUEST,
    NewKeyEnvelope, ServerWsMessage, UserDevice, UserE2eeBundle, UserIdentity, UserKeyBackupMeta,
    sanitize_device_label, utc_now_micros, validate_backup_ciphertext_b64, validate_gcm_nonce_b64,
    validate_p256_public_key_b64, validate_p256_signature_b64, validate_wrapped_key_b64,
};

use super::auth::{
    deserialize_opt_zeroizing_string, deserialize_zeroizing_string, verify_current_password,
};
use super::state::{AppState, AuthContext, ClientIp};

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

// ---- Request & Response Payloads ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PutIdentityRequest {
    identity_pub: String,
    #[serde(default)]
    reset: bool,
    #[serde(default, deserialize_with = "deserialize_opt_zeroizing_string")]
    current_password: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeIdentityResponse {
    #[serde(flatten)]
    pub identity: UserIdentity,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revoked_devices_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub backup_cleared: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BatchBundlesRequest {
    user_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeBundlesResponse {
    pub bundles: Vec<UserE2eeBundle>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RegisterDeviceRequest {
    device_id: Uuid,
    label: String,
    sign_pub: String,
    dh_pub: String,
    root_signature: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct ListDevicesQuery {
    #[serde(default)]
    include_revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeDevicesResponse {
    pub devices: Vec<UserDevice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewEpochEnvelopeInput {
    target_device_id: Uuid,
    ephemeral_pub: String,
    wrapped_key: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoricalEnvelopeInput {
    epoch: i32,
    target_device_id: Uuid,
    ephemeral_pub: String,
    wrapped_key: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateEpochRequest {
    expected_current_epoch: i32,
    sender_device_id: Uuid,
    envelopes: Vec<NewEpochEnvelopeInput>,
    #[serde(default)]
    historical_envelopes: Vec<HistoricalEnvelopeInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochRotationResponse {
    pub conversation_id: Uuid,
    pub epoch: i32,
    pub envelopes_created: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BackfillEnvelopesRequest {
    sender_device_id: Uuid,
    envelopes: Vec<HistoricalEnvelopeInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopesBackfillResponse {
    pub conversation_id: Uuid,
    pub envelopes_created: usize,
}

const DEFAULT_ENVELOPES_LIMIT: usize = 200;
const MAX_ENVELOPES_LIMIT: usize = 500;

#[derive(Debug, Deserialize)]
pub(super) struct ListEnvelopesQuery {
    device_id: Uuid,
    #[serde(default)]
    after_epoch: i32,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopesListResponse {
    pub conversation_id: Uuid,
    pub device_id: Uuid,
    pub envelopes: Vec<ConversationKeyEnvelope>,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PutBackupRequest {
    expected_version: i64,
    nonce: String,
    ciphertext: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteBackupRequest {
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    current_password: Zeroizing<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct E2eeBackupResponse {
    pub user_id: Uuid,
    pub version: i64,
    pub nonce: String,
    pub ciphertext: String,
    pub byte_size: i64,
    pub sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeBackupDeleteResponse {
    pub deleted: bool,
}

// ---- Handlers ----

/// `PUT /api/v1/e2ee/identity`
///
/// Publishes the authenticated user's Root Identity public key (`ECDSA P-256`).
/// Re-submitting the identical key is idempotent (`200 OK`); replacing an existing
/// key requires `reset: true` plus current-password re-authentication and atomically
/// revokes all active devices, deletes any stale Recovery Key backup, and notifies
/// conversation peers over WebSocket.
pub(super) async fn put_identity(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    auth: AuthContext,
    Json(req): Json<PutIdentityRequest>,
) -> Result<(StatusCode, Json<E2eeIdentityResponse>), AppError> {
    state.check_e2ee_write_rate_limit(auth.user.id)?;
    let identity_pub =
        validate_p256_public_key_b64(&req.identity_pub, "identity_pub").map_err(AppError::BadRequest)?;
    if req.reset {
        let current_password = req.current_password.ok_or_else(|| {
            AppError::BadRequest("current_password is required to reset an E2EE identity".into())
        })?;
        verify_current_password(&state, client_ip, &auth.user.username, current_password).await?;
    }
    state.acquire_e2ee_write_rate_limit_slot(auth.user.id)?;

    let res = state
        .store
        .upsert_user_identity(auth.user.id, identity_pub, req.reset, utc_now_micros())
        .await?;

    if res.identity_changed {
        state
            .broadcast_e2ee_peer_event(
                auth.user.id,
                ServerWsMessage::E2eeIdentityChanged {
                    user_id: auth.user.id,
                    identity_pub: res.identity.identity_pub.clone(),
                },
            )
            .await;
    }

    let status = if res.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(E2eeIdentityResponse {
            identity: res.identity,
            revoked_devices_count: res.revoked_devices.len(),
            backup_cleared: res.deleted_backup,
        }),
    ))
}

/// `GET /api/v1/e2ee/users/{id}/bundle`
///
/// Returns a user's public Root Identity key and active cross-signed devices.
pub(super) async fn get_user_bundle(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user_id): Path<Uuid>,
) -> Result<Json<UserE2eeBundle>, AppError> {
    state.acquire_e2ee_bundle_rate_limit_slot(auth.user.id)?;
    if state.store.get_user_by_id(user_id).await?.is_none() {
        return Err(AppError::NotFound("user not found".into()));
    }
    let bundles = state.store.list_users_e2ee_bundles(vec![user_id]).await?;
    let bundle = bundles.into_iter().next().unwrap_or(UserE2eeBundle {
        user_id,
        identity: None,
        devices: Vec::new(),
    });
    Ok(Json(bundle))
}

/// `POST /api/v1/e2ee/bundles`
///
/// Batch-fetches public E2EE bundles for up to `MAX_E2EE_BUNDLE_BATCH_USERS` users.
pub(super) async fn batch_get_bundles(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<BatchBundlesRequest>,
) -> Result<Json<E2eeBundlesResponse>, AppError> {
    if req.user_ids.is_empty() {
        return Err(AppError::BadRequest(
            "user_ids cannot be empty".into(),
        ));
    }
    if req.user_ids.len() > MAX_E2EE_BUNDLE_BATCH_USERS {
        return Err(AppError::BadRequest(format!(
            "user_ids cannot exceed {MAX_E2EE_BUNDLE_BATCH_USERS} entries"
        )));
    }
    state.acquire_e2ee_bundle_rate_limit_slot(auth.user.id)?;
    let bundles = state.store.list_users_e2ee_bundles(req.user_ids).await?;
    Ok(Json(E2eeBundlesResponse { bundles }))
}

/// `POST /api/v1/e2ee/devices`
///
/// Registers a new cross-signed device keypair under the authenticated user's
/// Root Identity key.
pub(super) async fn register_device(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<RegisterDeviceRequest>,
) -> Result<(StatusCode, Json<UserDevice>), AppError> {
    state.check_e2ee_write_rate_limit(auth.user.id)?;
    if req.device_id.is_nil() {
        return Err(AppError::BadRequest("device_id cannot be nil".into()));
    }
    let device_id = req.device_id;
    let label = sanitize_device_label(&req.label).map_err(AppError::BadRequest)?;
    let sign_pub =
        validate_p256_public_key_b64(&req.sign_pub, "sign_pub").map_err(AppError::BadRequest)?;
    let dh_pub =
        validate_p256_public_key_b64(&req.dh_pub, "dh_pub").map_err(AppError::BadRequest)?;
    let root_signature = validate_p256_signature_b64(&req.root_signature, "root_signature")
        .map_err(AppError::BadRequest)?;

    state.acquire_e2ee_write_rate_limit_slot(auth.user.id)?;

    let device = UserDevice {
        device_id,
        user_id: auth.user.id,
        label,
        sign_pub,
        dh_pub,
        root_signature,
        created_at: utc_now_micros(),
        revoked_at: None,
    };

    let created = state.store.register_user_device(device).await?;
    state
        .broadcast_e2ee_peer_event(
            auth.user.id,
            ServerWsMessage::E2eeDeviceChanged {
                user_id: auth.user.id,
                device_id: created.device_id,
                action: "registered".into(),
            },
        )
        .await;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `GET /api/v1/e2ee/devices`
///
/// Lists the authenticated user's own registered E2EE devices (active only by
/// default; pass `?include_revoked=true` to include revoked devices).
pub(super) async fn list_my_devices(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(query): Query<ListDevicesQuery>,
) -> Result<Json<E2eeDevicesResponse>, AppError> {
    let devices = state
        .store
        .list_user_devices(auth.user.id, query.include_revoked)
        .await?;
    Ok(Json(E2eeDevicesResponse { devices }))
}

/// `GET /api/v1/e2ee/devices/{device_id}`
///
/// Looks up a single public E2EE device record by ID (including soft-revoked devices)
/// so peers can verify signatures on historical envelopes sent before a device was revoked.
pub(super) async fn get_device(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(device_id): Path<Uuid>,
) -> Result<Json<UserDevice>, AppError> {
    state.acquire_e2ee_bundle_rate_limit_slot(auth.user.id)?;
    let device = state
        .store
        .get_user_device(device_id)
        .await?
        .ok_or_else(|| AppError::NotFound("device not found".into()))?;
    Ok(Json(device))
}

/// `DELETE /api/v1/e2ee/devices/{device_id}`
///
/// Soft-revokes a device owned by the authenticated user. Returns `404 Not Found`
/// if the device does not exist or belongs to another user.
pub(super) async fn revoke_device(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(device_id): Path<Uuid>,
) -> Result<Json<UserDevice>, AppError> {
    state.acquire_e2ee_write_rate_limit_slot(auth.user.id)?;
    let revoked = state
        .store
        .revoke_user_device(auth.user.id, device_id, utc_now_micros())
        .await?
        .ok_or_else(|| AppError::NotFound("device not found".into()))?;
    state
        .broadcast_e2ee_peer_event(
            auth.user.id,
            ServerWsMessage::E2eeDeviceChanged {
                user_id: auth.user.id,
                device_id: revoked.device_id,
                action: "revoked".into(),
            },
        )
        .await;
    Ok(Json(revoked))
}

/// `POST /api/v1/conversations/{id}/e2ee/epochs`
///
/// Atomically rotates a conversation's E2EE epoch from `expected_current_epoch` to
/// `expected_current_epoch + 1`, persists per-device wrapped key envelopes (and any
/// permitted historical backfill envelopes), and broadcasts `ServerWsMessage::EpochRotated`
/// to all committed conversation members.
pub(super) async fn create_conversation_epoch(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<CreateEpochRequest>,
) -> Result<(StatusCode, Json<EpochRotationResponse>), AppError> {
    // Acquire the caller's per-user write slot BEFORE membership checks and O(N)
    // P-256 validation so invalid trailing payloads cannot perform unthrottled CPU work.
    state.acquire_e2ee_write_rate_limit_slot(auth.user.id)?;
    // Verify membership BEFORE touching the shared per-conversation epoch bucket so
    // kicked or non-member callers cannot DoS legitimate rotations or probe activity.
    state
        .require_conversation_member(conversation_id, auth.user.id)
        .await?;
    state.acquire_e2ee_conv_epoch_rate_limit_slot(conversation_id)?;

    if req.expected_current_epoch < 0 {
        return Err(AppError::BadRequest(
            "expected_current_epoch must be non-negative".into(),
        ));
    }
    let next_epoch = req
        .expected_current_epoch
        .checked_add(1)
        .ok_or_else(|| AppError::BadRequest("epoch overflow".into()))?;

    let total_envelopes = req
        .envelopes
        .len()
        .saturating_add(req.historical_envelopes.len());
    if req.envelopes.is_empty() {
        return Err(AppError::BadRequest(
            "envelopes cannot be empty".into(),
        ));
    }
    if total_envelopes > MAX_ENVELOPES_PER_REQUEST {
        return Err(AppError::BadRequest(format!(
            "total envelopes cannot exceed {MAX_ENVELOPES_PER_REQUEST} per request"
        )));
    }

    let mut new_envelopes = Vec::with_capacity(req.envelopes.len());
    for env in req.envelopes {
        new_envelopes.push(validate_envelope_input(
            next_epoch,
            env.target_device_id,
            &env.ephemeral_pub,
            &env.wrapped_key,
            &env.signature,
        )?);
    }

    let mut historical_envelopes = Vec::with_capacity(req.historical_envelopes.len());
    for env in req.historical_envelopes {
        if env.epoch < 1 || env.epoch > req.expected_current_epoch {
            return Err(AppError::BadRequest(format!(
                "historical envelope epoch must be between 1 and {}",
                req.expected_current_epoch
            )));
        }
        historical_envelopes.push(validate_envelope_input(
            env.epoch,
            env.target_device_id,
            &env.ephemeral_pub,
            &env.wrapped_key,
            &env.signature,
        )?);
    }

    let result = state
        .store
        .create_conversation_e2ee_epoch(
            conversation_id,
            auth.user.id,
            req.sender_device_id,
            req.expected_current_epoch,
            new_envelopes,
            historical_envelopes,
            utc_now_micros(),
        )
        .await?;

    let new_epoch = result.conversation.current_e2ee_epoch;
    for &member_id in &result.committed_members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::EpochRotated {
                conversation_id,
                epoch: new_epoch,
                sender_device_id: req.sender_device_id,
            },
        );
    }

    Ok((
        StatusCode::CREATED,
        Json(EpochRotationResponse {
            conversation_id,
            epoch: new_epoch,
            envelopes_created: result.inserted_envelopes.len(),
        }),
    ))
}

/// `POST /api/v1/conversations/{id}/e2ee/envelopes`
///
/// Backfills key envelopes for existing epochs (`1..=current_e2ee_epoch`) without
/// advancing the conversation's epoch.
pub(super) async fn backfill_conversation_envelopes(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<BackfillEnvelopesRequest>,
) -> Result<Json<EnvelopesBackfillResponse>, AppError> {
    // Acquire the caller's per-user write slot BEFORE O(N) P-256 validation.
    state.acquire_e2ee_write_rate_limit_slot(auth.user.id)?;
    if req.envelopes.is_empty() {
        return Err(AppError::BadRequest(
            "envelopes cannot be empty".into(),
        ));
    }
    if req.envelopes.len() > MAX_ENVELOPES_PER_REQUEST {
        return Err(AppError::BadRequest(format!(
            "envelopes cannot exceed {MAX_ENVELOPES_PER_REQUEST} per request"
        )));
    }

    let mut validated = Vec::with_capacity(req.envelopes.len());
    for env in req.envelopes {
        if env.epoch < 1 {
            return Err(AppError::BadRequest(
                "envelope epoch must be positive".into(),
            ));
        }
        validated.push(validate_envelope_input(
            env.epoch,
            env.target_device_id,
            &env.ephemeral_pub,
            &env.wrapped_key,
            &env.signature,
        )?);
    }

    let inserted = state
        .store
        .insert_conversation_e2ee_envelopes(
            conversation_id,
            auth.user.id,
            req.sender_device_id,
            validated,
            utc_now_micros(),
        )
        .await?;

    Ok(Json(EnvelopesBackfillResponse {
        conversation_id,
        envelopes_created: inserted.len(),
    }))
}

/// `GET /api/v1/conversations/{id}/e2ee/envelopes?device_id=<uuid>&after_epoch=<int>&limit=<int>`
///
/// Fetches up to `limit` (default 200, max 500) key envelopes in `conversation_id`
/// addressed strictly to an active device owned by the authenticated user.
pub(super) async fn list_conversation_envelopes(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Query(query): Query<ListEnvelopesQuery>,
) -> Result<Json<EnvelopesListResponse>, AppError> {
    if query.after_epoch < 0 {
        return Err(AppError::BadRequest(
            "after_epoch must be non-negative".into(),
        ));
    }
    let limit = match query.limit {
        Some(0) => {
            return Err(AppError::BadRequest(format!(
                "limit must be between 1 and {MAX_ENVELOPES_LIMIT}"
            )));
        }
        Some(n) if n > MAX_ENVELOPES_LIMIT => {
            return Err(AppError::BadRequest(format!(
                "limit must be between 1 and {MAX_ENVELOPES_LIMIT}"
            )));
        }
        Some(n) => n,
        None => DEFAULT_ENVELOPES_LIMIT,
    };

    state.acquire_e2ee_bundle_rate_limit_slot(auth.user.id)?;

    let mut envelopes = state
        .store
        .list_conversation_e2ee_envelopes_for_device(
            conversation_id,
            auth.user.id,
            query.device_id,
            query.after_epoch,
            limit + 1,
        )
        .await?;
    let has_more = envelopes.len() > limit;
    if has_more {
        envelopes.truncate(limit);
    }
    Ok(Json(EnvelopesListResponse {
        conversation_id,
        device_id: query.device_id,
        envelopes,
        has_more,
    }))
}

/// `PUT /api/v1/e2ee/backup`
///
/// Creates (`expected_version = 0`) or atomically updates (`expected_version = current`)
/// the authenticated user's opaque encrypted Recovery Key backup blob. Note that any
/// active authenticated session can update the backup via optimistic locking for
/// seamless multi-device sync.
pub(super) async fn put_backup(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<PutBackupRequest>,
) -> Result<(StatusCode, Json<UserKeyBackupMeta>), AppError> {
    // Acquire the caller's backup rate-limit slot BEFORE 2 MiB base64 decode +
    // canonical re-encoding so malformed payloads cannot burn unthrottled CPU/memory.
    state.acquire_e2ee_backup_rate_limit_slot(auth.user.id)?;
    if req.expected_version < 0 {
        return Err(AppError::BadRequest(
            "expected_version must be non-negative".into(),
        ));
    }
    let nonce = validate_gcm_nonce_b64(&req.nonce, "nonce").map_err(AppError::BadRequest)?;
    let ciphertext = validate_backup_ciphertext_b64(&req.ciphertext).map_err(AppError::BadRequest)?;

    let res = state
        .store
        .upsert_user_key_backup(
            auth.user.id,
            req.expected_version,
            nonce,
            ciphertext,
            utc_now_micros(),
        )
        .await?;

    let status = if res.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(res.backup.meta())))
}

/// `GET /api/v1/e2ee/backup`
///
/// Downloads the authenticated user's opaque encrypted Recovery Key backup.
pub(super) async fn get_backup(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<E2eeBackupResponse>, AppError> {
    state.acquire_e2ee_backup_rate_limit_slot(auth.user.id)?;
    let backup = state
        .store
        .get_user_key_backup(auth.user.id)
        .await?
        .ok_or_else(|| AppError::NotFound("no E2EE key backup found".into()))?;
    let meta = backup.meta();
    Ok(Json(E2eeBackupResponse {
        user_id: meta.user_id,
        version: meta.version,
        nonce: meta.nonce,
        ciphertext: BASE64_STD.encode(&backup.ciphertext),
        byte_size: meta.byte_size,
        sha256: meta.sha256,
        updated_at: meta.updated_at,
    }))
}

/// `DELETE /api/v1/e2ee/backup`
///
/// Deletes the authenticated user's encrypted Recovery Key backup (idempotent),
/// requiring current-password re-authentication to guard against accidental
/// deletion (note: active sessions can still `PUT` backup updates via optimistic
/// locking for seamless multi-device sync).
pub(super) async fn delete_backup(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    auth: AuthContext,
    Json(req): Json<DeleteBackupRequest>,
) -> Result<Json<E2eeBackupDeleteResponse>, AppError> {
    state.check_e2ee_backup_rate_limit(auth.user.id)?;
    verify_current_password(&state, client_ip, &auth.user.username, req.current_password).await?;
    state.acquire_e2ee_backup_rate_limit_slot(auth.user.id)?;
    let deleted = state.store.delete_user_key_backup(auth.user.id).await?;
    Ok(Json(E2eeBackupDeleteResponse { deleted }))
}

fn validate_envelope_input(
    epoch: i32,
    target_device_id: Uuid,
    ephemeral_pub: &str,
    wrapped_key: &str,
    signature: &str,
) -> Result<NewKeyEnvelope, AppError> {
    let ephemeral_pub = validate_p256_public_key_b64(ephemeral_pub, "ephemeral_pub")
        .map_err(AppError::BadRequest)?;
    let wrapped_key = validate_wrapped_key_b64(wrapped_key).map_err(AppError::BadRequest)?;
    let signature =
        validate_p256_signature_b64(signature, "signature").map_err(AppError::BadRequest)?;
    Ok(NewKeyEnvelope {
        epoch,
        target_device_id,
        ephemeral_pub,
        wrapped_key,
        signature,
    })
}

pub mod custom_db;
pub mod mirrored;
pub mod postgres;
mod postgres_e2ee;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("e2ee required: {0}")]
    E2eeRequired(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("insufficient storage: {0}")]
    InsufficientStorage(String),

    #[error("service busy: {0}")]
    Busy(String),

    #[error("postgres error: {0}")]
    Postgres(#[from] sqlx::Error),

    #[error("custom db error: {0}")]
    CustomDb(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("task join error: {0}")]
    Join(String),

    #[error("encryption error: {0}")]
    Encryption(String),
}

pub type StorageResult<T> = Result<T, StorageError>;

/// Controls how (and whether) PostgreSQL traffic is mirrored into `db-engine`.
///
/// PostgreSQL is always the authoritative source of truth; the mode only changes
/// how much latency and validation the custom DB mirror adds to each request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorMode {
    /// Every write waits for the mirrored `db-engine` write to complete, and every
    /// read is verified against `db-engine`.
    #[default]
    Sync,
    /// Writes are enqueued onto the bounded `db-engine` worker queue without
    /// waiting for completion (falling back to backpressure only when the queue
    /// is saturated); reads are still verified.
    Async,
    /// Writes are mirrored (synchronously) but reads are served from PostgreSQL
    /// only, without shadow-read verification against `db-engine`.
    WriteOnly,
    /// `db-engine` is never touched.
    Disabled,
}

impl MirrorMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            MirrorMode::Sync => "sync",
            MirrorMode::Async => "async",
            MirrorMode::WriteOnly => "write_only",
            MirrorMode::Disabled => "disabled",
        }
    }

    /// Whether writes are mirrored into `db-engine` at all.
    pub fn mirrors_writes(&self) -> bool {
        !matches!(self, MirrorMode::Disabled)
    }

    /// Whether reads are shadow-verified against `db-engine`.
    pub fn verifies_reads(&self) -> bool {
        matches!(self, MirrorMode::Sync | MirrorMode::Async)
    }
}

impl std::fmt::Display for MirrorMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for MirrorMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sync" => Ok(MirrorMode::Sync),
            "async" => Ok(MirrorMode::Async),
            "write_only" => Ok(MirrorMode::WriteOnly),
            "disabled" => Ok(MirrorMode::Disabled),
            other => Err(format!(
                "invalid mirror mode '{other}' (expected one of: sync, async, write_only, disabled)"
            )),
        }
    }
}

/// Result of marking a message delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryUpdate {
    /// Conversation containing the message (used to order mirror writes after `PutMessage`).
    pub conversation_id: Uuid,
    /// Authoritative delivery timestamp after the update.
    pub delivered_at: Option<OffsetDateTime>,
    /// `true` only when `delivered_at` transitioned from `NULL` to `Some` in this call.
    pub newly_delivered: bool,
}

/// Lightweight receipt for a message whose `delivered_at` transitioned from `NULL`
/// inside a batch delivery update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveredReceipt {
    pub message_id: Uuid,
    pub conversation_id: Uuid,
    pub sender_id: Uuid,
    pub delivered_at: OffsetDateTime,
}

/// Parameters for creating a message inside an existing conversation while validating
/// membership, direct/group recipient rules, and optional attachment ownership in a
/// single PostgreSQL round-trip.
#[derive(Debug, Clone)]
pub struct ValidatedMessageInput {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub sender_id: Uuid,
    pub explicit_recipient_id: Option<Uuid>,
    pub explicit_content_type: Option<String>,
    pub body: String,
    pub attachment_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

/// Parsed `If-None-Match` precondition for conditional attachment downloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfNoneMatch {
    /// Matches any existing authorized representation (`If-None-Match: *`).
    Any,
    /// Matches if the representation's lowercase 64-hex SHA-256 appears in the list.
    Tags(Vec<String>),
}

impl IfNoneMatch {
    pub fn matches(&self, sha256: &str) -> bool {
        match self {
            IfNoneMatch::Any => true,
            IfNoneMatch::Tags(tags) => tags.iter().any(|t| t == sha256),
        }
    }
}

/// Result of a single-query authorized attachment lookup with optional `If-None-Match`
/// short-circuiting so unauthorized or 304 requests never fetch the binary payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachmentAccess {
    NotFound,
    NotMember,
    BeforeJoin,
    UnlinkedForbidden,
    NotModified(crate::models::AttachmentMeta),
    Authorized(crate::models::Attachment),
}

/// Result of advancing a member's conversation read cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadCursorUpdate {
    /// Authoritative read cursor after clamping to `conversation.last_seq` and taking the max.
    pub cursor: crate::models::ReadCursor,
    /// `true` only when `last_read_seq` strictly increased.
    pub advanced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscrepancyKind {
    WriteError,
    ReadError,
    ReadMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscrepancyEvent {
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    pub operation: String,
    pub kind: DiscrepancyKind,
    pub key_or_id: String,
    pub details: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postgres_value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_db_value: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationStats {
    pub writes_attempted: u64,
    pub writes_succeeded: u64,
    pub write_errors: u64,
    pub reads_checked: u64,
    pub reads_matched: u64,
    pub read_mismatches: u64,
    pub read_errors: u64,
    pub avg_postgres_write_ms: f64,
    pub avg_custom_db_write_ms: f64,
    pub avg_postgres_read_ms: f64,
    pub avg_custom_db_read_ms: f64,
    pub custom_db_file_bytes: Option<u64>,
    /// Estimated live payload bytes in `db-engine` (excluding obsolete/dead records).
    #[serde(default)]
    pub custom_db_live_bytes: u64,
    /// Reclaimable obsolete/dead bytes currently in `db-engine`.
    #[serde(default)]
    pub custom_db_dead_bytes: u64,
    /// Number of live keys currently indexed in `db-engine`.
    #[serde(default)]
    pub custom_db_live_keys: usize,
    /// Torn trailing bytes recovered when `db-engine` opened.
    #[serde(default)]
    pub custom_db_recovered_bytes: u64,
    /// Number of online compactions completed by `db-engine` since startup.
    #[serde(default)]
    pub custom_db_compactions: u64,
    /// Active mirroring mode.
    #[serde(default)]
    pub mirror_mode: MirrorMode,
    /// Operations currently queued for the `db-engine` worker thread.
    #[serde(default)]
    pub custom_db_queue_depth: usize,
    pub recent_discrepancies: Vec<DiscrepancyEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditDiscrepancy {
    pub entity_type: String,
    pub entity_id: String,
    pub issue: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postgres_value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_db_value: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    pub in_sync: bool,
    pub users_checked: usize,
    pub sessions_checked: usize,
    pub conversations_checked: usize,
    pub messages_checked: usize,
    #[serde(default)]
    pub attachments_checked: usize,
    #[serde(default)]
    pub e2ee_identities_checked: usize,
    #[serde(default)]
    pub e2ee_devices_checked: usize,
    #[serde(default)]
    pub e2ee_envelopes_checked: usize,
    #[serde(default)]
    pub e2ee_backups_checked: usize,
    pub discrepancies: Vec<AuditDiscrepancy>,
}

/// Result of publishing or resetting a user's E2EE Root Identity public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityUpsertResult {
    pub identity: crate::models::UserIdentity,
    pub created: bool,
    pub identity_changed: bool,
    pub revoked_devices: Vec<crate::models::UserDevice>,
    pub evicted_device_ids: Vec<Uuid>,
    pub evicted_envelopes: Vec<(Uuid, i32, Uuid)>,
    pub deleted_backup: bool,
}

/// Result of registering a cross-signed E2EE device (including any pruned old revoked devices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRegisterResult {
    pub device: crate::models::UserDevice,
    pub evicted_device_ids: Vec<Uuid>,
    pub evicted_envelopes: Vec<(Uuid, i32, Uuid)>,
}

/// Result of removing a member from a group conversation (including purged E2EE envelopes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRemovalResult {
    pub conversation: crate::models::Conversation,
    /// `(epoch, target_device_id)` envelopes purged from `conversation_key_envelopes`.
    pub purged_envelopes: Vec<(i32, Uuid)>,
}

/// Result of atomically advancing a conversation's E2EE epoch and inserting envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochRotationResult {
    pub conversation: crate::models::Conversation,
    pub committed_members: Vec<Uuid>,
    pub inserted_envelopes: Vec<crate::models::ConversationKeyEnvelope>,
}

/// Result of creating or updating a user's encrypted Recovery Key backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupUpsertResult {
    pub backup: crate::models::UserKeyBackup,
    pub created: bool,
}

/// Parameters for creating a new message in storage.
#[derive(Debug, Clone)]
pub struct NewMessage {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub sender_id: Uuid,
    pub recipient_id: Option<Uuid>,
    pub content_type: String,
    pub body: String,
    pub attachment_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
}
/// Parameters for atomically updating a user's password hash and rotating or revoking sessions.
pub struct PasswordRotation<'a> {
    pub user_id: Uuid,
    pub current_token_hash: &'a str,
    pub expected_password_hash: &'a str,
    pub new_password_hash: &'a str,
    pub new_session: Option<&'a crate::models::Session>,
    pub now: OffsetDateTime,
    pub idle_cutoff: Option<OffsetDateTime>,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

/// Summary of a bounded at-rest re-encryption batch across PostgreSQL and `db-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReencryptReport {
    pub active_key_id: String,
    pub messages_reencrypted: usize,
    pub attachments_reencrypted: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub healed_messages: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub healed_attachments: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub skipped_messages: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub skipped_attachments: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub orphans_removed: usize,
    pub remaining_messages: u64,
    pub remaining_attachments: u64,
    pub done: bool,
}

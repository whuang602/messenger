pub mod custom_db;
pub mod mirrored;
pub mod postgres;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("postgres error: {0}")]
    Postgres(#[from] sqlx::Error),

    #[error("custom db error: {0}")]
    CustomDb(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("task join error: {0}")]
    Join(String),
}

pub type StorageResult<T> = Result<T, StorageError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscrepancyKind {
    WriteError,
    ReadError,
    ReadMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscrepancyEvent {
    pub timestamp: DateTime<Utc>,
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
    pub checked_at: DateTime<Utc>,
    pub in_sync: bool,
    pub users_checked: usize,
    pub sessions_checked: usize,
    pub conversations_checked: usize,
    pub messages_checked: usize,
    pub discrepancies: Vec<AuditDiscrepancy>,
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
    pub created_at: DateTime<Utc>,
}

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;

use crate::models::{Attachment, sha256_hex, utc_now_micros};
use crate::storage::{DiscrepancyEvent, DiscrepancyKind, StorageResult};

/// Maximum serialized size of a single value snapshot kept in telemetry or audit
/// output. Larger snapshots are replaced by a truncated preview, bounding the RAM
/// held by `recent_discrepancies` to roughly `max_discrepancies * 2 * 2 KiB`.
pub const MAX_SNAPSHOT_BYTES: usize = 2 * 1024;

/// Maximum number of discrepancies returned by a single full audit. Anything
/// beyond this is summarized in a final synthetic entry.
pub const MAX_AUDIT_DISCREPANCIES: usize = 1000;

#[derive(Debug)]
pub(super) struct TelemetryState {
    pub(super) max_discrepancies: usize,
    pub(super) writes_attempted: u64,
    pub(super) writes_succeeded: u64,
    pub(super) write_errors: u64,
    pub(super) reads_checked: u64,
    pub(super) reads_matched: u64,
    pub(super) read_mismatches: u64,
    pub(super) read_errors: u64,
    pub(super) total_pg_write_us: u128,
    pub(super) total_custom_write_us: u128,
    pub(super) total_pg_read_us: u128,
    pub(super) total_custom_read_us: u128,
    pub(super) discrepancies: VecDeque<DiscrepancyEvent>,
}

impl TelemetryState {
    pub(super) fn new(max_discrepancies: usize) -> Self {
        Self {
            max_discrepancies,
            writes_attempted: 0,
            writes_succeeded: 0,
            write_errors: 0,
            reads_checked: 0,
            reads_matched: 0,
            read_mismatches: 0,
            read_errors: 0,
            total_pg_write_us: 0,
            total_custom_write_us: 0,
            total_pg_read_us: 0,
            total_custom_read_us: 0,
            discrepancies: VecDeque::new(),
        }
    }

    pub(super) fn push_discrepancy(&mut self, event: DiscrepancyEvent) {
        if self.max_discrepancies == 0 {
            return;
        }
        while self.discrepancies.len() >= self.max_discrepancies {
            self.discrepancies.pop_front();
        }
        self.discrepancies.push_back(event);
    }
}

pub(super) type Telemetry = Arc<Mutex<TelemetryState>>;
pub(super) fn record_write(
    telemetry: &Mutex<TelemetryState>,
    operation: &str,
    key_or_id: String,
    pg_elapsed: Duration,
    custom_elapsed: Duration,
    custom_res: StorageResult<()>,
) {
    // Build the (small) event before taking the lock.
    let event = match custom_res {
        Ok(()) => None,
        Err(err) => {
            tracing::warn!(
                operation,
                key = %key_or_id,
                error = %err,
                "custom db mirrored write failed"
            );
            Some(DiscrepancyEvent {
                timestamp: utc_now_micros(),
                operation: operation.to_string(),
                kind: DiscrepancyKind::WriteError,
                key_or_id,
                details: err.to_string(),
                postgres_value: None,
                custom_db_value: None,
            })
        }
    };

    let mut state = telemetry.lock().unwrap_or_else(|e| e.into_inner());
    state.writes_attempted += 1;
    state.total_pg_write_us += pg_elapsed.as_micros();
    state.total_custom_write_us += custom_elapsed.as_micros();
    match event {
        None => state.writes_succeeded += 1,
        Some(event) => {
            state.write_errors += 1;
            state.push_discrepancy(event);
        }
    }
}

enum ReadOutcome {
    Matched,
    Mismatch(DiscrepancyEvent),
    Error(DiscrepancyEvent),
}

/// Builds a redacted, size-bounded summary of an attachment for discrepancy
/// telemetry and audit reports without exposing raw binary bytes.
pub(super) fn redacted_attachment_summary(att: &Attachment) -> serde_json::Value {
    serde_json::json!({
        "id": att.meta.id,
        "conversation_id": att.meta.conversation_id,
        "uploader_id": att.meta.uploader_id,
        "content_type": att.meta.content_type,
        "filename": att.meta.filename,
        "byte_size": att.meta.byte_size,
        "sha256": att.meta.sha256,
        "actual_data_sha256": sha256_hex(&att.data),
        "data": format!("<redacted:{} bytes>", att.data.len()),
    })
}

/// Builds a redacted, size-bounded summary of an encrypted Recovery Key backup
/// for discrepancy telemetry and audit reports without exposing raw ciphertext bytes.
pub(super) fn redacted_backup_summary(backup: &crate::models::UserKeyBackup) -> serde_json::Value {
    let meta = backup.meta();
    serde_json::json!({
        "user_id": meta.user_id,
        "version": meta.version,
        "nonce": meta.nonce,
        "byte_size": meta.byte_size,
        "sha256": meta.sha256,
        "updated_at": meta.updated_at,
        "ciphertext": format!("<redacted:{} bytes>", backup.ciphertext.len()),
    })
}

/// Serializes `value` into a redacted, size-bounded JSON snapshot suitable for
/// telemetry and audit output: session tokens are redacted, message bodies,
/// wrapped keys, and backup ciphertexts are replaced by their byte length, and
/// anything larger than [`MAX_SNAPSHOT_BYTES`] is replaced by a truncated preview.
pub(super) fn snapshot<T: Serialize + ?Sized>(value: &T) -> Option<serde_json::Value> {
    let value = serde_json::to_value(value).ok()?;
    Some(bound_snapshot(sanitize_value(value)))
}

pub(super) fn verify_read<T: PartialEq + Serialize>(
    telemetry: &Mutex<TelemetryState>,
    operation: &str,
    key_or_id: String,
    pg_elapsed: Duration,
    pg_val: &T,
    custom_elapsed: Duration,
    custom_res: StorageResult<T>,
) {
    // Compare and build redacted, size-bounded snapshots *outside* the lock.
    let outcome = match custom_res {
        Ok(custom_val) if *pg_val == custom_val => ReadOutcome::Matched,
        Ok(custom_val) => {
            tracing::warn!(
                operation,
                key = %key_or_id,
                "custom db read mismatch detected against postgres"
            );
            ReadOutcome::Mismatch(DiscrepancyEvent {
                timestamp: utc_now_micros(),
                operation: operation.to_string(),
                kind: DiscrepancyKind::ReadMismatch,
                key_or_id,
                details: "custom db value differed from postgres value".into(),
                postgres_value: snapshot(pg_val),
                custom_db_value: snapshot(&custom_val),
            })
        }
        Err(err) => {
            tracing::warn!(
                operation,
                key = %key_or_id,
                error = %err,
                "custom db mirrored read failed"
            );
            ReadOutcome::Error(DiscrepancyEvent {
                timestamp: utc_now_micros(),
                operation: operation.to_string(),
                kind: DiscrepancyKind::ReadError,
                key_or_id,
                details: err.to_string(),
                postgres_value: snapshot(pg_val),
                custom_db_value: None,
            })
        }
    };

    let mut state = telemetry.lock().unwrap_or_else(|e| e.into_inner());
    state.reads_checked += 1;
    state.total_pg_read_us += pg_elapsed.as_micros();
    state.total_custom_read_us += custom_elapsed.as_micros();
    match outcome {
        ReadOutcome::Matched => state.reads_matched += 1,
        ReadOutcome::Mismatch(event) => {
            state.read_mismatches += 1;
            state.push_discrepancy(event);
        }
        ReadOutcome::Error(event) => {
            state.read_errors += 1;
            state.push_discrepancy(event);
        }
    }
}

/// Recursively redacts sensitive fields (`token`, `body`, `password_hash`,
/// `wrapped_key`, `ciphertext`) from a JSON value.
pub fn sanitize_value(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let v = match (k.as_str(), v) {
                        ("token", Value::String(token)) => Value::String(redact_token(&token)),
                        ("body" | "wrapped_key" | "ciphertext", Value::String(secret)) => {
                            Value::String(format!("<redacted:{} bytes>", secret.len()))
                        }
                        ("ciphertext", Value::Array(bytes)) => {
                            Value::String(format!("<redacted:{} bytes>", bytes.len()))
                        }
                        ("password_hash", Value::Null) => Value::Null,
                        ("password_hash", _) => Value::String("<redacted>".into()),
                        ("token" | "body" | "wrapped_key" | "ciphertext", Value::Null) => {
                            Value::Null
                        }
                        ("token" | "body" | "wrapped_key" | "ciphertext", _) => {
                            Value::String("<redacted>".into())
                        }
                        (_, other) => sanitize_value(other),
                    };
                    (k, v)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(sanitize_value).collect()),
        other => other,
    }
}

fn bound_snapshot(value: serde_json::Value) -> serde_json::Value {
    let serialized = match serde_json::to_string(&value) {
        Ok(s) => s,
        Err(_) => return serde_json::Value::String("<unserializable>".into()),
    };
    if serialized.len() <= MAX_SNAPSHOT_BYTES {
        return value;
    }
    // Leave headroom for JSON escaping of the preview string plus wrapper fields.
    let preview = truncate_at_char_boundary(&serialized, MAX_SNAPSHOT_BYTES / 2);
    serde_json::json!({
        "truncated": true,
        "original_bytes": serialized.len(),
        "preview": preview,
    })
}

fn truncate_at_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Redacts a session token for logs/telemetry, keeping at most the first 8
/// characters. Safe for arbitrary (including multi-byte UTF-8) input.
pub fn redact_token(token: &str) -> String {
    if token.chars().count() <= 8 {
        "***".into()
    } else {
        format!("{}...", token.chars().take(8).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Conversation, Message};
    use uuid::Uuid;

    #[test]
    fn redact_token_handles_multibyte_utf8() {
        assert_eq!(redact_token("short"), "***");
        assert_eq!(redact_token("abcdefghijkl"), "abcdefgh...");
        // Would panic with byte slicing (`&token[..8]`).
        assert_eq!(redact_token("ééééééééé"), "éééééééé...");
    }

    #[test]
    fn sanitize_redacts_tokens_and_bodies_recursively() {
        let v = serde_json::json!([
            { "token": "supersecrettoken", "user_id": "u" },
            { "body": "hello 🌍", "seq": 1, "nested": { "body": "x" } }
        ]);
        let s = sanitize_value(v);
        assert_eq!(s[0]["token"], "supersec...");
        assert_eq!(s[0]["user_id"], "u");
        assert_eq!(s[1]["body"], format!("<redacted:{} bytes>", "hello 🌍".len()));
        assert_eq!(s[1]["nested"]["body"], "<redacted:1 bytes>");
        assert_eq!(s[1]["seq"], 1);
    }

    #[test]
    fn sanitize_redacts_conversation_summary_last_message_body() {
        use crate::models::{ConversationKind, ConversationSummary};

        let conv_id = Uuid::new_v4();
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let secret_body = "TOP-SECRET-SUMMARY-PREVIEW-42";
        let summary = ConversationSummary {
            conversation: Conversation {
                id: conv_id,
                kind: ConversationKind::Direct,
                direct_key: Some(format!("{alice}:{bob}")),
                name: None,
                creator_id: None,
                share_history_with_new_members: false,
                current_e2ee_epoch: 0,
                members: vec![alice, bob],
                last_seq: 1,
                created_at: utc_now_micros(),
            },
            last_read_seq: 0,
            unread_count: 1,
            last_message: Some(Message {
                id: Uuid::new_v4(),
                conversation_id: conv_id,
                seq: 1,
                sender_id: alice,
                recipient_id: Some(bob),
                content_type: "text/plain".into(),
                body: secret_body.into(),
                attachment: None,
                created_at: utc_now_micros(),
                delivered_at: None,
            }),
        };

        let snap = snapshot(&vec![summary]).unwrap();
        let serialized = serde_json::to_string(&snap).unwrap();
        assert!(!serialized.contains(secret_body));
        assert!(serialized.contains(&format!("<redacted:{} bytes>", secret_body.len())));
    }

    #[test]
    fn snapshots_are_size_bounded() {
        let big: Vec<String> = (0..2000).map(|i| format!("item-{i}")).collect();
        let snap = snapshot(&big).unwrap();
        assert_eq!(snap["truncated"], true);
        assert!(serde_json::to_string(&snap).unwrap().len() <= MAX_SNAPSHOT_BYTES + 256);
    }

    #[test]
    fn sanitize_redacts_e2ee_wrapped_key_and_ciphertext() {
        let v = serde_json::json!({
            "wrapped_key": "WRAPPED_KEY_SECRET_BASE64",
            "nested": {
                "ciphertext": "BACKUP_CIPHERTEXT_SECRET_BASE64"
            },
            "raw_backup": {
                "ciphertext": [1, 2, 3, 4, 5, 6]
            },
            "epoch": 3
        });
        let s = sanitize_value(v);
        assert_eq!(s["wrapped_key"], "<redacted:25 bytes>");
        assert_eq!(s["nested"]["ciphertext"], "<redacted:31 bytes>");
        assert_eq!(s["raw_backup"]["ciphertext"], "<redacted:6 bytes>");
        assert_eq!(s["epoch"], 3);
    }
}

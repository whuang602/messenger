use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::models::{Conversation, Message, Session, User, utc_now_micros};
use crate::storage::custom_db::CustomDbStore;
use crate::storage::postgres::PostgresStore;
use crate::storage::{
    AuditDiscrepancy, AuditReport, DiscrepancyEvent, DiscrepancyKind, NewMessage, StorageResult,
    ValidationStats,
};

#[derive(Debug)]
struct TelemetryState {
    max_discrepancies: usize,
    writes_attempted: u64,
    writes_succeeded: u64,
    write_errors: u64,
    reads_checked: u64,
    reads_matched: u64,
    read_mismatches: u64,
    read_errors: u64,
    total_pg_write_us: u128,
    total_custom_write_us: u128,
    total_pg_read_us: u128,
    total_custom_read_us: u128,
    discrepancies: VecDeque<DiscrepancyEvent>,
}

impl TelemetryState {
    fn new(max_discrepancies: usize) -> Self {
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

    fn push_discrepancy(&mut self, event: DiscrepancyEvent) {
        if self.max_discrepancies == 0 {
            return;
        }
        while self.discrepancies.len() >= self.max_discrepancies {
            self.discrepancies.pop_front();
        }
        self.discrepancies.push_back(event);
    }
}

/// Dual-storage coordinator: PostgreSQL is the authoritative source of truth, and every
/// write is synchronously mirrored 1-for-1 into `whuang602/database` (`db-engine`).
///
/// Every read queries both engines and verifies exact structural parity. Any error or
/// divergence in `db-engine` is logged and recorded in telemetry without failing the
/// user-facing chat request.
#[derive(Debug, Clone)]
pub struct MirroredStore {
    postgres: PostgresStore,
    custom_db: CustomDbStore,
    telemetry: Arc<Mutex<TelemetryState>>,
}

impl MirroredStore {
    pub fn new(
        postgres: PostgresStore,
        custom_db: CustomDbStore,
        max_discrepancies: usize,
    ) -> Self {
        Self {
            postgres,
            custom_db,
            telemetry: Arc::new(Mutex::new(TelemetryState::new(max_discrepancies))),
        }
    }

    pub fn postgres(&self) -> &PostgresStore {
        &self.postgres
    }

    pub fn custom_db(&self) -> &CustomDbStore {
        &self.custom_db
    }

    pub async fn migrate(&self) -> StorageResult<()> {
        self.postgres.migrate().await
    }

    pub async fn ping_postgres(&self) -> StorageResult<()> {
        self.postgres.ping().await
    }

    pub fn validation_stats(&self) -> ValidationStats {
        let state = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        let avg_ms = |total_us: u128, count: u64| -> f64 {
            if count == 0 {
                0.0
            } else {
                (total_us as f64 / count as f64) / 1000.0
            }
        };

        ValidationStats {
            writes_attempted: state.writes_attempted,
            writes_succeeded: state.writes_succeeded,
            write_errors: state.write_errors,
            reads_checked: state.reads_checked,
            reads_matched: state.reads_matched,
            read_mismatches: state.read_mismatches,
            read_errors: state.read_errors,
            avg_postgres_write_ms: avg_ms(state.total_pg_write_us, state.writes_attempted),
            avg_custom_db_write_ms: avg_ms(state.total_custom_write_us, state.writes_attempted),
            avg_postgres_read_ms: avg_ms(state.total_pg_read_us, state.reads_checked),
            avg_custom_db_read_ms: avg_ms(state.total_custom_read_us, state.reads_checked),
            custom_db_file_bytes: self.custom_db.file_size_bytes(),
            recent_discrepancies: state.discrepancies.iter().cloned().collect(),
        }
    }

    // ---- Users ----

    pub async fn create_user(&self, user: &User) -> StorageResult<()> {
        let t0 = Instant::now();
        self.postgres.create_user(user).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.put_user(user.clone()).await;
        self.record_write(
            "create_user",
            user.id.to_string(),
            pg_elapsed,
            t1.elapsed(),
            custom_res,
        );
        Ok(())
    }

    pub async fn get_user_by_id(&self, id: Uuid) -> StorageResult<Option<User>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_user_by_id(id).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.get_user_by_id(id).await;
        self.verify_read(
            "get_user_by_id",
            id.to_string(),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    pub async fn get_user_by_username(&self, username: &str) -> StorageResult<Option<User>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_user_by_username(username).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self
            .custom_db
            .get_user_by_username(username.to_string())
            .await;
        self.verify_read(
            "get_user_by_username",
            username.to_string(),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    pub async fn list_users(&self) -> StorageResult<Vec<User>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_users().await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.list_users().await;
        self.verify_read(
            "list_users",
            "all".into(),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    // ---- Sessions ----

    pub async fn create_session(&self, session: &Session) -> StorageResult<()> {
        let t0 = Instant::now();
        self.postgres.create_session(session).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.put_session(session.clone()).await;
        self.record_write(
            "create_session",
            redact_token(&session.token),
            pg_elapsed,
            t1.elapsed(),
            custom_res,
        );
        Ok(())
    }

    pub async fn get_session(&self, token: &str) -> StorageResult<Option<Session>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_session(token).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.get_session(token.to_string()).await;
        self.verify_read(
            "get_session",
            redact_token(token),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    pub async fn delete_session(&self, token: &str) -> StorageResult<()> {
        let t0 = Instant::now();
        self.postgres.delete_session(token).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.delete_session(token.to_string()).await;
        self.record_write(
            "delete_session",
            redact_token(token),
            pg_elapsed,
            t1.elapsed(),
            custom_res,
        );
        Ok(())
    }

    // ---- Conversations ----

    pub async fn get_or_create_direct_conversation(
        &self,
        proposed: &Conversation,
    ) -> StorageResult<Conversation> {
        let t0 = Instant::now();
        let canonical = self
            .postgres
            .get_or_create_direct_conversation(proposed)
            .await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.put_conversation(canonical.clone()).await;
        self.record_write(
            "get_or_create_direct_conversation",
            canonical.id.to_string(),
            pg_elapsed,
            t1.elapsed(),
            custom_res,
        );
        Ok(canonical)
    }

    pub async fn get_conversation(&self, id: Uuid) -> StorageResult<Option<Conversation>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_conversation(id).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.get_conversation(id).await;
        self.verify_read(
            "get_conversation",
            id.to_string(),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    pub async fn list_user_conversations(&self, user_id: Uuid) -> StorageResult<Vec<Conversation>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_user_conversations(user_id).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.list_user_conversations(user_id).await;
        self.verify_read(
            "list_user_conversations",
            user_id.to_string(),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    // ---- Messages ----

    pub async fn create_message(&self, new_msg: &NewMessage) -> StorageResult<Message> {
        let t0 = Instant::now();
        let canonical = self.postgres.create_message(new_msg).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.put_message(canonical.clone()).await;
        self.record_write(
            "create_message",
            canonical.id.to_string(),
            pg_elapsed,
            t1.elapsed(),
            custom_res,
        );
        Ok(canonical)
    }

    pub async fn get_message(&self, id: Uuid) -> StorageResult<Option<Message>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_message(id).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self.custom_db.get_message(id).await;
        self.verify_read(
            "get_message",
            id.to_string(),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    pub async fn list_messages(
        &self,
        conversation_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .list_messages(conversation_id, after_seq, limit)
            .await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self
            .custom_db
            .list_messages(conversation_id, after_seq, limit)
            .await;
        self.verify_read(
            "list_messages",
            format!("{conversation_id}:after={after_seq}:limit={limit}"),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    pub async fn list_undelivered_messages(&self, recipient_id: Uuid) -> StorageResult<Vec<Message>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_undelivered_messages(recipient_id).await?;
        let pg_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let custom_res = self
            .custom_db
            .list_undelivered_messages(recipient_id)
            .await;
        self.verify_read(
            "list_undelivered_messages",
            recipient_id.to_string(),
            pg_elapsed,
            &pg_val,
            t1.elapsed(),
            custom_res,
        );
        Ok(pg_val)
    }

    pub async fn mark_message_delivered(
        &self,
        message_id: Uuid,
        delivered_at: DateTime<Utc>,
    ) -> StorageResult<Option<Message>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .mark_message_delivered(message_id, delivered_at)
            .await?;
        let pg_elapsed = t0.elapsed();

        if let Some(ref msg) = pg_val {
            let canonical_ts = msg.delivered_at.unwrap_or(delivered_at);
            let t1 = Instant::now();
            let custom_res = self
                .custom_db
                .mark_message_delivered(msg.id, canonical_ts)
                .await
                .map(|_| ());
            self.record_write(
                "mark_message_delivered",
                msg.id.to_string(),
                pg_elapsed,
                t1.elapsed(),
                custom_res,
            );
        }

        Ok(pg_val)
    }

    // ---- Full 1-to-1 Parity Audit ----

    /// Performs an exhaustive 1-to-1 comparison of every user, session, conversation,
    /// and message between PostgreSQL and `db-engine`.
    pub async fn run_full_audit(&self) -> StorageResult<AuditReport> {
        let mut discrepancies = Vec::new();

        // 1. Users
        let pg_users = self.postgres.list_users().await?;
        let custom_users = self.custom_db.list_users().await?;
        compare_maps(
            "user",
            pg_users.iter().map(|u| (u.id.to_string(), u)).collect(),
            custom_users.iter().map(|u| (u.id.to_string(), u)).collect(),
            &mut discrepancies,
        );

        // 2. Sessions (compare by full token, redact token in any discrepancy output)
        let pg_sessions = self.postgres.list_sessions().await?;
        let custom_sessions = self.custom_db.list_sessions().await?;
        let pg_session_map: HashMap<String, &Session> = pg_sessions
            .iter()
            .map(|s| (s.token.clone(), s))
            .collect();
        let custom_session_map: HashMap<String, &Session> = custom_sessions
            .iter()
            .map(|s| (s.token.clone(), s))
            .collect();
        for (token, pg_item) in &pg_session_map {
            match custom_session_map.get(token) {
                None => discrepancies.push(AuditDiscrepancy {
                    entity_type: "session".into(),
                    entity_id: redact_token(token),
                    issue: "missing in custom db".into(),
                    postgres_value: Some(serde_json::json!({
                        "user_id": pg_item.user_id,
                        "created_at": pg_item.created_at,
                    })),
                    custom_db_value: None,
                }),
                Some(custom_item) if pg_item != custom_item => discrepancies.push(AuditDiscrepancy {
                    entity_type: "session".into(),
                    entity_id: redact_token(token),
                    issue: "value mismatch between postgres and custom db".into(),
                    postgres_value: Some(serde_json::json!({
                        "user_id": pg_item.user_id,
                        "created_at": pg_item.created_at,
                    })),
                    custom_db_value: Some(serde_json::json!({
                        "user_id": custom_item.user_id,
                        "created_at": custom_item.created_at,
                    })),
                }),
                Some(_) => {}
            }
        }
        for (token, custom_item) in &custom_session_map {
            if !pg_session_map.contains_key(token) {
                discrepancies.push(AuditDiscrepancy {
                    entity_type: "session".into(),
                    entity_id: redact_token(token),
                    issue: "extra record in custom db not present in postgres".into(),
                    postgres_value: None,
                    custom_db_value: Some(serde_json::json!({
                        "user_id": custom_item.user_id,
                        "created_at": custom_item.created_at,
                    })),
                });
            }
        }

        // 3. Conversations
        let pg_convs = self.postgres.list_all_conversations().await?;
        let custom_convs = self.custom_db.list_all_conversations().await?;
        compare_maps(
            "conversation",
            pg_convs.iter().map(|c| (c.id.to_string(), c)).collect(),
            custom_convs.iter().map(|c| (c.id.to_string(), c)).collect(),
            &mut discrepancies,
        );

        // 4. Messages
        let pg_msgs = self.postgres.list_all_messages().await?;
        let custom_msgs = self.custom_db.list_all_messages().await?;
        compare_maps(
            "message",
            pg_msgs.iter().map(|m| (m.id.to_string(), m)).collect(),
            custom_msgs.iter().map(|m| (m.id.to_string(), m)).collect(),
            &mut discrepancies,
        );

        Ok(AuditReport {
            checked_at: utc_now_micros(),
            in_sync: discrepancies.is_empty(),
            users_checked: pg_users.len(),
            sessions_checked: pg_sessions.len(),
            conversations_checked: pg_convs.len(),
            messages_checked: pg_msgs.len(),
            discrepancies,
        })
    }

    // ---- Internal Telemetry Helpers ----

    fn record_write(
        &self,
        operation: &str,
        key_or_id: String,
        pg_elapsed: Duration,
        custom_elapsed: Duration,
        custom_res: StorageResult<()>,
    ) {
        let mut state = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        state.writes_attempted += 1;
        state.total_pg_write_us += pg_elapsed.as_micros();
        state.total_custom_write_us += custom_elapsed.as_micros();

        match custom_res {
            Ok(()) => {
                state.writes_succeeded += 1;
            }
            Err(err) => {
                state.write_errors += 1;
                tracing::warn!(
                    operation,
                    key = %key_or_id,
                    error = %err,
                    "custom db mirrored write failed"
                );
                state.push_discrepancy(DiscrepancyEvent {
                    timestamp: utc_now_micros(),
                    operation: operation.to_string(),
                    kind: DiscrepancyKind::WriteError,
                    key_or_id,
                    details: err.to_string(),
                    postgres_value: None,
                    custom_db_value: None,
                });
            }
        }
    }

    fn verify_read<T: PartialEq + Serialize>(
        &self,
        operation: &str,
        key_or_id: String,
        pg_elapsed: Duration,
        pg_val: &T,
        custom_elapsed: Duration,
        custom_res: StorageResult<T>,
    ) {
        let mut state = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        state.reads_checked += 1;
        state.total_pg_read_us += pg_elapsed.as_micros();
        state.total_custom_read_us += custom_elapsed.as_micros();

        match custom_res {
            Ok(custom_val) if pg_val == &custom_val => {
                state.reads_matched += 1;
            }
            Ok(custom_val) => {
                state.read_mismatches += 1;
                tracing::warn!(
                    operation,
                    key = %key_or_id,
                    "custom db read mismatch detected against postgres"
                );
                state.push_discrepancy(DiscrepancyEvent {
                    timestamp: utc_now_micros(),
                    operation: operation.to_string(),
                    kind: DiscrepancyKind::ReadMismatch,
                    key_or_id,
                    details: "custom db value differed from postgres value".into(),
                    postgres_value: serde_json::to_value(pg_val).ok(),
                    custom_db_value: serde_json::to_value(&custom_val).ok(),
                });
            }
            Err(err) => {
                state.read_errors += 1;
                tracing::warn!(
                    operation,
                    key = %key_or_id,
                    error = %err,
                    "custom db mirrored read failed"
                );
                state.push_discrepancy(DiscrepancyEvent {
                    timestamp: utc_now_micros(),
                    operation: operation.to_string(),
                    kind: DiscrepancyKind::ReadError,
                    key_or_id,
                    details: err.to_string(),
                    postgres_value: serde_json::to_value(pg_val).ok(),
                    custom_db_value: None,
                });
            }
        }
    }
}

fn compare_maps<T: PartialEq + Serialize>(
    entity_type: &str,
    pg_map: HashMap<String, &T>,
    custom_map: HashMap<String, &T>,
    out: &mut Vec<AuditDiscrepancy>,
) {
    for (id, pg_item) in &pg_map {
        match custom_map.get(id) {
            None => out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: id.clone(),
                issue: "missing in custom db".into(),
                postgres_value: serde_json::to_value(pg_item).ok(),
                custom_db_value: None,
            }),
            Some(custom_item) if pg_item != custom_item => out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: id.clone(),
                issue: "value mismatch between postgres and custom db".into(),
                postgres_value: serde_json::to_value(pg_item).ok(),
                custom_db_value: serde_json::to_value(custom_item).ok(),
            }),
            Some(_) => {}
        }
    }

    for (id, custom_item) in &custom_map {
        if !pg_map.contains_key(id) {
            out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: id.clone(),
                issue: "extra record in custom db not present in postgres".into(),
                postgres_value: None,
                custom_db_value: serde_json::to_value(custom_item).ok(),
            });
        }
    }
}

fn redact_token(token: &str) -> String {
    if token.len() <= 8 {
        "***".into()
    } else {
        format!("{}...", &token[..8])
    }
}

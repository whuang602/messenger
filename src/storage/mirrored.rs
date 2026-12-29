use std::collections::{BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use db_engine::Engine;
use serde::Serialize;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::crypto::{DataCipher, decrypt_attachment_bytes_opt, decrypt_message_body_opt};
use crate::models::{
    Attachment, AttachmentMeta, Conversation, ConversationSummary, Message, ReadCursor, Session,
    User, UserCredentials, sha256_hex, truncate_to_utc_micros, utc_now_micros,
};
use crate::storage::custom_db::{CustomDbStore, MirrorWrite, PendingWrite, ops};
use crate::storage::postgres::PostgresStore;
use crate::storage::{
    AuditDiscrepancy, AuditReport, DeliveryUpdate, DiscrepancyEvent, DiscrepancyKind, MirrorMode,
    NewMessage, ReadCursorUpdate, StorageError, StorageResult, ValidationStats,
};

/// Maximum serialized size of a single value snapshot kept in telemetry or audit
/// output. Larger snapshots are replaced by a truncated preview, bounding the RAM
/// held by `recent_discrepancies` to roughly `max_discrepancies * 2 * 2 KiB`.
pub const MAX_SNAPSHOT_BYTES: usize = 2 * 1024;

/// Maximum number of discrepancies returned by a single full audit. Anything
/// beyond this is summarized in a final synthetic entry.
pub const MAX_AUDIT_DISCREPANCIES: usize = 1000;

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

type Telemetry = Arc<Mutex<TelemetryState>>;
type ConvLockMap = Arc<Mutex<HashMap<Uuid, Weak<tokio::sync::Mutex<()>>>>>;

struct ConvLockGuard {
    conversation_id: Uuid,
    locks: ConvLockMap,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for ConvLockGuard {
    fn drop(&mut self) {
        // Release the async mutex before touching the map so waiters proceed
        // immediately, then prune the weak entry if no strong references remain.
        drop(self.guard.take());
        if let Ok(mut map) = self.locks.lock()
            && map
                .get(&self.conversation_id)
                .is_some_and(|w| w.strong_count() == 0)
        {
            map.remove(&self.conversation_id);
        }
    }
}

/// Dual-storage coordinator: PostgreSQL is the authoritative source of truth, and
/// writes are mirrored 1-for-1 into `whuang602/database` (`db-engine`) according to
/// the configured [`MirrorMode`].
///
/// - Every write runs as a detached task (PostgreSQL commit + mirror submission),
///   so a client disconnect that drops the request future cannot leave PostgreSQL
///   committed but the mirror write unsubmitted.
/// - Mirror writes are applied by `CustomDbStore`'s single FIFO worker thread, so
///   dependent writes (create message → mark delivered) are applied in order.
/// - Per-conversation mutations and message/read-cursor updates serialize
///   `(PostgreSQL tx + custom_db FIFO enqueue)` under a weak-ref per-conversation
///   lock so PG commit order is always identical to `db-engine` FIFO order.
/// - Reads (in `Sync`/`Async` mode) are shadow-verified against `db-engine`. Any
///   error or divergence is logged and recorded in (redacted, size-bounded)
///   telemetry without failing the user-facing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackfillSummary {
    pub skipped: bool,
    pub users: usize,
    pub sessions: usize,
    pub conversations: usize,
    pub messages: usize,
    pub read_cursors: usize,
    pub attachments: usize,
}

impl BackfillSummary {
    fn skipped() -> Self {
        Self {
            skipped: true,
            users: 0,
            sessions: 0,
            conversations: 0,
            messages: 0,
            read_cursors: 0,
            attachments: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MirroredStore {
    postgres: PostgresStore,
    custom_db: CustomDbStore,
    mode: MirrorMode,
    cipher: Option<DataCipher>,
    session_idle_ttl_days: u64,
    telemetry: Telemetry,
    audit_permit: Arc<Semaphore>,
    conv_locks: ConvLockMap,
    user_locks: ConvLockMap,
}

impl MirroredStore {
    /// Creates a store in the default [`MirrorMode::Sync`] mode.
    pub fn new(
        postgres: PostgresStore,
        custom_db: CustomDbStore,
        max_discrepancies: usize,
    ) -> Self {
        Self::new_with_mode(postgres, custom_db, max_discrepancies, MirrorMode::default())
    }

    pub fn new_with_mode(
        postgres: PostgresStore,
        custom_db: CustomDbStore,
        max_discrepancies: usize,
        mode: MirrorMode,
    ) -> Self {
        Self {
            postgres,
            custom_db,
            mode,
            cipher: None,
            session_idle_ttl_days: crate::config::DEFAULT_SESSION_IDLE_TTL_DAYS,
            telemetry: Arc::new(Mutex::new(TelemetryState::new(max_discrepancies))),
            audit_permit: Arc::new(Semaphore::new(1)),
            conv_locks: Arc::new(Mutex::new(HashMap::new())),
            user_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Enables or disables AES-256-GCM encryption at rest for message bodies and attachments.
    pub fn with_cipher(mut self, cipher: Option<DataCipher>) -> Self {
        self.cipher = cipher;
        self
    }

    /// Configures sliding idle session expiration in days (`0` disables idle expiry;
    /// clamped to `MAX_SESSION_IDLE_TTL_DAYS`).
    pub fn with_session_idle_ttl_days(mut self, days: u64) -> Self {
        self.session_idle_ttl_days = days.min(crate::config::MAX_SESSION_IDLE_TTL_DAYS);
        self
    }

    pub fn session_idle_ttl_days(&self) -> u64 {
        self.session_idle_ttl_days
    }

    pub fn encryption_enabled(&self) -> bool {
        self.cipher.is_some()
    }

    pub fn postgres(&self) -> &PostgresStore {
        &self.postgres
    }

    pub fn custom_db(&self) -> &CustomDbStore {
        &self.custom_db
    }

    pub fn mode(&self) -> MirrorMode {
        self.mode
    }

    pub async fn migrate(&self) -> StorageResult<()> {
        self.postgres.migrate().await?;
        let now = utc_now_micros();
        let idle_days = self
            .session_idle_ttl_days
            .min(crate::config::MAX_SESSION_IDLE_TTL_DAYS);
        let idle_cutoff = if idle_days > 0 {
            now.checked_sub(time::Duration::days(idle_days as i64))
        } else {
            None
        };
        let pg_deleted_tokens = self
            .postgres
            .delete_expired_sessions(now, idle_cutoff)
            .await?;
        let pg_deleted = pg_deleted_tokens.len();
        if self.mode.mirrors_writes() {
            let purged = self.custom_db.purge_sessions_for_migration_v4().await?;
            if purged > 0 {
                tracing::info!(
                    purged,
                    "purged legacy sessions from custom db for auth v4 migration"
                );
            }
            if !self.custom_db.is_session_v7_migrated().await? {
                let pg_live_sessions = self.postgres.list_sessions().await?;
                let synced_v7 = self
                    .custom_db
                    .sync_sessions_for_migration_v7(pg_live_sessions)
                    .await?;
                if synced_v7 > 0 {
                    tracing::info!(
                        synced_v7,
                        "synced sessions into custom db for session management v7 migration"
                    );
                }
            }
            if !pg_deleted_tokens.is_empty() {
                self.custom_db
                    .write(MirrorWrite::DeleteSessions(pg_deleted_tokens))
                    .await?;
                tracing::info!(
                    deleted = pg_deleted,
                    "cleaned up expired sessions on startup"
                );
            }
        } else if pg_deleted > 0 {
            tracing::info!(
                postgres_deleted = pg_deleted,
                "cleaned up expired sessions on startup"
            );
        }
        Ok(())
    }

    pub async fn ping_postgres(&self) -> StorageResult<()> {
        self.postgres.ping().await
    }

    /// Populates an empty (or interrupted-backfill) `db-engine` file from PostgreSQL
    /// on startup using a single `REPEATABLE READ READ ONLY` snapshot.
    ///
    /// Useful after replacing or rebuilding a local `db-engine` file (for example,
    /// during on-disk format upgrades or on ephemeral storage) while keeping
    /// PostgreSQL as the source of truth.
    pub async fn backfill_custom_db_if_empty(&self) -> StorageResult<BackfillSummary> {
        const MESSAGE_BATCH_SIZE: usize = 1000;

        if self.mode == MirrorMode::Disabled {
            return Ok(BackfillSummary::skipped());
        }

        let backfill_state = self.custom_db.get_backfill_state().await?;
        match backfill_state.as_deref() {
            Some("complete") => return Ok(BackfillSummary::skipped()),
            Some("in_progress") => {
                tracing::warn!("resuming interrupted startup backfill from postgres");
            }
            _ => {
                let existing_users = self.custom_db.list_users().await?;
                let existing_convs = self.custom_db.list_all_conversations().await?;
                if !existing_users.is_empty() || !existing_convs.is_empty() {
                    return Ok(BackfillSummary::skipped());
                }
            }
        }

        let mut tx = self.postgres.begin_repeatable_read_tx().await?;
        let users = PostgresStore::list_user_credentials_in_tx(&mut tx).await?;
        let sessions = PostgresStore::list_sessions_in_tx(&mut tx).await?;
        let conversations = PostgresStore::list_all_conversations_in_tx(&mut tx).await?;
        let attachment_ids = PostgresStore::list_all_attachment_ids_in_tx(&mut tx).await?;
        let read_cursors = PostgresStore::list_all_read_cursors_in_tx(&mut tx).await?;
        let member_visibilities = PostgresStore::list_all_member_visibilities_in_tx(&mut tx).await?;
        let first_msg_batch =
            PostgresStore::list_messages_batch_in_tx(&mut tx, None, MESSAGE_BATCH_SIZE).await?;

        if users.is_empty()
            && sessions.is_empty()
            && conversations.is_empty()
            && attachment_ids.is_empty()
            && first_msg_batch.is_empty()
            && read_cursors.is_empty()
            && member_visibilities.is_empty()
        {
            tx.commit().await?;
            return Ok(BackfillSummary {
                skipped: false,
                users: 0,
                sessions: 0,
                conversations: 0,
                messages: 0,
                read_cursors: 0,
                attachments: 0,
            });
        }

        self.custom_db.set_backfill_state("in_progress").await?;
        self.custom_db.flush().await?;

        for creds in &users {
            self.custom_db.put_user_credentials(creds.clone()).await?;
        }
        for session in &sessions {
            self.custom_db.put_session(session.clone()).await?;
        }
        for conv in &conversations {
            self.custom_db.put_conversation(conv.clone()).await?;
        }
        // Apply per-member visibility cutoffs before messages so per-member unread
        // sequence indexes never accumulate pre-join messages.
        for vis in &member_visibilities {
            self.custom_db.put_member_visibility(vis.clone()).await?;
        }

        let mut attachments_count = 0usize;
        for att_id in &attachment_ids {
            if let Some(att) = PostgresStore::get_attachment_in_tx(&mut tx, *att_id).await? {
                self.custom_db.put_attachment(att).await?;
                attachments_count += 1;
            }
        }

        let mut messages_count = 0usize;
        let mut batch = first_msg_batch;
        while !batch.is_empty() {
            let last_cursor = batch.last().map(|m| (m.conversation_id, m.seq));
            let batch_len = batch.len();
            for msg in batch {
                self.custom_db.put_message(msg).await?;
                messages_count += 1;
            }
            if batch_len < MESSAGE_BATCH_SIZE {
                break;
            }
            batch = PostgresStore::list_messages_batch_in_tx(
                &mut tx,
                last_cursor,
                MESSAGE_BATCH_SIZE,
            )
            .await?;
        }

        // Apply read cursors after messages so per-member unread sequence indexes
        // in db-engine are pruned to match PostgreSQL.
        for cursor in &read_cursors {
            self.custom_db.put_read_cursor(cursor.clone()).await?;
        }

        tx.commit().await?;
        self.custom_db.flush().await?;
        self.custom_db.set_backfill_state("complete").await?;
        self.custom_db.flush().await?;

        Ok(BackfillSummary {
            skipped: false,
            users: users.len(),
            sessions: sessions.len(),
            conversations: conversations.len(),
            messages: messages_count,
            read_cursors: read_cursors.len(),
            attachments: attachments_count,
        })
    }

    /// Drains every pending mirrored `db-engine` operation, then stops the worker
    /// thread and releases the custom DB file lock. Call once during graceful
    /// shutdown, after the HTTP server has stopped accepting requests.
    pub async fn shutdown(&self) {
        let depth = self.custom_db.queue_depth();
        tracing::info!(pending = depth, "draining custom db mirror queue");
        self.custom_db.shutdown().await;
        tracing::info!("custom db mirror stopped");
    }

    pub fn validation_stats(&self) -> ValidationStats {
        let avg_ms = |total_us: u128, count: u64| -> f64 {
            if count == 0 {
                0.0
            } else {
                (total_us as f64 / count as f64) / 1000.0
            }
        };
        // Read in-memory engine stats before taking the telemetry lock.
        let db_stats = self.custom_db.stats().ok();
        let custom_db_file_bytes = db_stats
            .map(|s| s.file_bytes)
            .or_else(|| self.custom_db.file_size_bytes());
        let custom_db_live_bytes = db_stats.map_or(0, |s| s.live_bytes);
        let custom_db_dead_bytes = db_stats.map_or(0, |s| s.dead_bytes);
        let custom_db_live_keys = db_stats.map_or(0, |s| s.live_keys);
        let custom_db_recovered_bytes = db_stats.map_or(0, |s| s.recovered_bytes);
        let custom_db_compactions = self.custom_db.compactions();
        let custom_db_queue_depth = self.custom_db.queue_depth();

        let state = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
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
            custom_db_file_bytes,
            custom_db_live_bytes,
            custom_db_dead_bytes,
            custom_db_live_keys,
            custom_db_recovered_bytes,
            custom_db_compactions,
            mirror_mode: self.mode,
            custom_db_queue_depth,
            recent_discrepancies: state.discrepancies.iter().cloned().collect(),
        }
    }

    // ---- Users ----

    pub async fn create_user(&self, user: &User) -> StorageResult<()> {
        self.create_user_with_password(user, None).await
    }

    pub async fn create_user_with_password(
        &self,
        user: &User,
        password_hash: Option<String>,
    ) -> StorageResult<()> {
        let this = self.clone();
        let creds = UserCredentials {
            user: user.clone(),
            password_hash,
        };
        detached(async move {
            let t0 = Instant::now();
            this.postgres
                .create_user_with_password(&creds.user, creds.password_hash.as_deref())
                .await?;
            let pg_elapsed = t0.elapsed();
            let id = creds.user.id.to_string();
            this.mirror_write(
                "create_user",
                id,
                pg_elapsed,
                MirrorWrite::PutUserCredentials(creds),
            )
            .await;
            Ok(())
        })
        .await
    }

    pub async fn get_user_by_id(&self, id: Uuid) -> StorageResult<Option<User>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_user_by_id(id).await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read("get_user_by_id", || id.to_string(), pg_elapsed, &pg_val, move |e| {
            ops::get_user_by_id(e, id)
        })
        .await;
        Ok(pg_val)
    }

    pub async fn get_user_by_username(&self, username: &str) -> StorageResult<Option<User>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_user_by_username(username).await?;
        let pg_elapsed = t0.elapsed();
        let name = username.to_string();
        self.shadow_read(
            "get_user_by_username",
            || username.to_string(),
            pg_elapsed,
            &pg_val,
            move |e| ops::get_user_by_username(e, &name),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn get_user_credentials_by_username(
        &self,
        username: &str,
    ) -> StorageResult<Option<UserCredentials>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .get_user_credentials_by_username(username)
            .await?;
        let pg_elapsed = t0.elapsed();
        let name = username.to_string();
        self.shadow_read(
            "get_user_credentials_by_username",
            || username.to_string(),
            pg_elapsed,
            &pg_val,
            move |e| ops::get_user_credentials_by_username(e, &name),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn list_users(&self) -> StorageResult<Vec<User>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_users().await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read("list_users", || "all".into(), pg_elapsed, &pg_val, ops::list_users)
            .await;
        Ok(pg_val)
    }

    pub async fn update_user_password(
        &self,
        user_id: Uuid,
        password_hash: String,
    ) -> StorageResult<bool> {
        let this = self.clone();
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let updated = this
                .postgres
                .update_user_password(user_id, &password_hash)
                .await?;
            let pg_elapsed = t0.elapsed();
            let Some(creds) = updated else {
                return Ok(false);
            };
            let pending = this
                .enqueue_mirror_write(MirrorWrite::PutUserCredentials(creds))
                .await;
            drop(_lock);
            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "update_user_password",
                    user_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(true)
        })
        .await
    }

    /// Atomically verifies `caller_token_hash` (active and unexpired) and
    /// `expected_password_hash`, updates `user_id`'s password hash, deletes all existing
    /// sessions for `user_id`, and optionally inserts `new_session` in a single PostgreSQL
    /// transaction and a single `db-engine` `WriteBatch` under `lock_user(user_id)`.
    ///
    /// Returns `Ok(Some(revoked_count))` on success, or `Ok(None)` without mirroring to
    /// `db-engine` if the caller's session was revoked/expired or the password hash changed.
    #[allow(clippy::too_many_arguments)]
    pub async fn change_password_and_rotate_sessions(
        &self,
        user_id: Uuid,
        caller_token_hash: &str,
        expected_password_hash: &str,
        new_password_hash: String,
        new_session: Option<&Session>,
        now: OffsetDateTime,
        idle_cutoff: Option<OffsetDateTime>,
    ) -> StorageResult<Option<u64>> {
        let this = self.clone();
        let caller_token_hash = caller_token_hash.to_string();
        let expected_password_hash = expected_password_hash.to_string();
        let new_session = new_session.map(normalize_session_for_storage);
        let now = truncate_to_utc_micros(now);
        let idle_cutoff = idle_cutoff.map(truncate_to_utc_micros);
        if let Some(ref s) = new_session
            && s.user_id != user_id
        {
            return Err(StorageError::InvalidInput(
                "rotated session user_id must match target user".into(),
            ));
        }
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let Some(deleted_tokens) = this
                .postgres
                .change_password_and_rotate_sessions(
                    user_id,
                    &caller_token_hash,
                    &expected_password_hash,
                    &new_password_hash,
                    new_session.as_ref(),
                    now,
                    idle_cutoff,
                )
                .await?
            else {
                return Ok(None);
            };
            let pg_elapsed = t0.elapsed();
            let revoked_count = deleted_tokens.len() as u64;
            let pending = this
                .enqueue_mirror_write(MirrorWrite::ChangePassword {
                    user_id,
                    password_hash: new_password_hash,
                    deleted_tokens,
                    new_session,
                })
                .await;
            drop(_lock);
            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "change_password_and_rotate_sessions",
                    user_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(Some(revoked_count))
        })
        .await
    }

    // ---- Sessions ----

    pub async fn create_session(&self, session: &Session) -> StorageResult<()> {
        let this = self.clone();
        let session = normalize_session_for_storage(session);
        detached(async move {
            let _lock = this.lock_user(session.user_id).await;
            let t0 = Instant::now();
            this.postgres.create_session(&session).await?;
            let pg_elapsed = t0.elapsed();
            let key = redact_token(&session.token);
            let pending = this
                .enqueue_mirror_write(MirrorWrite::PutSession(session))
                .await;
            drop(_lock);
            if let Some(pending) = pending {
                this.finish_mirror_write("create_session", key, pg_elapsed, pending)
                    .await;
            }
            Ok(())
        })
        .await
    }

    /// Inserts `session` only if `session.user_id`'s stored `password_hash` still
    /// equals `expected_password_hash`, preventing a concurrent login from minting
    /// a session after a password change.
    pub async fn create_session_if_password_hash_matches(
        &self,
        session: &Session,
        expected_password_hash: &str,
    ) -> StorageResult<bool> {
        let this = self.clone();
        let session = normalize_session_for_storage(session);
        let expected_password_hash = expected_password_hash.to_string();
        detached(async move {
            let _lock = this.lock_user(session.user_id).await;
            let t0 = Instant::now();
            let inserted = this
                .postgres
                .create_session_if_password_hash_matches(&session, &expected_password_hash)
                .await?;
            let pg_elapsed = t0.elapsed();
            if inserted {
                let key = redact_token(&session.token);
                let pending = this
                    .enqueue_mirror_write(MirrorWrite::PutSession(session))
                    .await;
                drop(_lock);
                if let Some(pending) = pending {
                    this.finish_mirror_write(
                        "create_session_if_password_hash_matches",
                        key,
                        pg_elapsed,
                        pending,
                    )
                    .await;
                }
            }
            Ok(inserted)
        })
        .await
    }

    pub async fn get_session(&self, token: &str) -> StorageResult<Option<Session>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_session(token).await?;
        let pg_elapsed = t0.elapsed();
        let owned = token.to_string();
        self.shadow_read(
            "get_session",
            || redact_token(token),
            pg_elapsed,
            &pg_val,
            move |e| ops::get_session(e, &owned),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn list_user_sessions(&self, user_id: Uuid) -> StorageResult<Vec<Session>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_user_sessions(user_id).await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "list_user_sessions",
            || user_id.to_string(),
            pg_elapsed,
            &pg_val,
            move |e| ops::list_user_sessions(e, user_id),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn delete_session(&self, user_id: Uuid, token: &str) -> StorageResult<()> {
        let this = self.clone();
        let token = token.to_string();
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            this.postgres.delete_session(&token).await?;
            let pg_elapsed = t0.elapsed();
            let key = redact_token(&token);
            let pending = this
                .enqueue_mirror_write(MirrorWrite::DeleteSession(token))
                .await;
            drop(_lock);
            if let Some(pending) = pending {
                this.finish_mirror_write("delete_session", key, pg_elapsed, pending)
                    .await;
            }
            Ok(())
        })
        .await
    }

    pub async fn delete_session_by_id(
        &self,
        user_id: Uuid,
        session_id: Uuid,
    ) -> StorageResult<Option<String>> {
        let this = self.clone();
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let deleted_token = this
                .postgres
                .delete_session_by_id(user_id, session_id)
                .await?;
            let pg_elapsed = t0.elapsed();
            if let Some(ref token) = deleted_token {
                let key = redact_token(token);
                let pending = this
                    .enqueue_mirror_write(MirrorWrite::DeleteSession(token.clone()))
                    .await;
                drop(_lock);
                if let Some(pending) = pending {
                    this.finish_mirror_write("delete_session_by_id", key, pg_elapsed, pending)
                        .await;
                }
            }
            Ok(deleted_token)
        })
        .await
    }

    pub async fn delete_user_sessions(
        &self,
        user_id: Uuid,
        except_token_hash: Option<&str>,
    ) -> StorageResult<Vec<String>> {
        let this = self.clone();
        let except = except_token_hash.map(str::to_string);
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let deleted_tokens = this
                .postgres
                .delete_user_sessions(user_id, except.as_deref())
                .await?;
            let pg_elapsed = t0.elapsed();
            if !deleted_tokens.is_empty() {
                let pending = this
                    .enqueue_mirror_write(MirrorWrite::DeleteSessions(deleted_tokens.clone()))
                    .await;
                drop(_lock);
                if let Some(pending) = pending {
                    this.finish_mirror_write(
                        "delete_user_sessions",
                        user_id.to_string(),
                        pg_elapsed,
                        pending,
                    )
                    .await;
                }
            }
            Ok(deleted_tokens)
        })
        .await
    }

    pub async fn touch_session(
        &self,
        user_id: Uuid,
        token: &str,
        last_seen_at: OffsetDateTime,
    ) -> StorageResult<bool> {
        let this = self.clone();
        let token = token.to_string();
        let last_seen_at = truncate_to_utc_micros(last_seen_at);
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let updated = this.postgres.touch_session(&token, last_seen_at).await?;
            let pg_elapsed = t0.elapsed();
            if updated {
                let key = redact_token(&token);
                let pending = this
                    .enqueue_mirror_write(MirrorWrite::TouchSession {
                        token,
                        last_seen_at,
                    })
                    .await;
                drop(_lock);
                if let Some(pending) = pending {
                    this.finish_mirror_write("touch_session", key, pg_elapsed, pending)
                        .await;
                }
            }
            Ok(updated)
        })
        .await
    }

    // ---- Conversations ----

    pub async fn get_or_create_direct_conversation(
        &self,
        proposed: &Conversation,
    ) -> StorageResult<Conversation> {
        let this = self.clone();
        let proposed = proposed.clone();
        detached(async move {
            let t0 = Instant::now();
            let canonical = this
                .postgres
                .get_or_create_direct_conversation(&proposed)
                .await?;
            let pg_elapsed = t0.elapsed();
            // The custom DB merges `last_seq` (never regressing it), so re-putting an
            // existing conversation is safe even if messages raced ahead of us.
            this.mirror_write(
                "get_or_create_direct_conversation",
                canonical.id.to_string(),
                pg_elapsed,
                MirrorWrite::PutConversation(canonical.clone()),
            )
            .await;
            Ok(canonical)
        })
        .await
    }

    pub async fn create_group_conversation(
        &self,
        conv: &Conversation,
    ) -> StorageResult<Conversation> {
        let this = self.clone();
        let conv = conv.clone();
        detached(async move {
            let t0 = Instant::now();
            let canonical = this.postgres.create_group_conversation(&conv).await?;
            let pg_elapsed = t0.elapsed();
            this.mirror_write(
                "create_group_conversation",
                canonical.id.to_string(),
                pg_elapsed,
                MirrorWrite::PutConversation(canonical.clone()),
            )
            .await;
            Ok(canonical)
        })
        .await
    }

    pub async fn add_conversation_member(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        target_user_id: Uuid,
    ) -> StorageResult<Option<Conversation>> {
        let this = self.clone();
        detached(async move {
            let conv_guard = this.lock_conversation(conversation_id).await;
            let t0 = Instant::now();
            let updated = this
                .postgres
                .add_conversation_member_with_visibility(conversation_id, actor_id, target_user_id)
                .await?;
            let pg_elapsed = t0.elapsed();
            let pending = match updated.as_ref() {
                Some((canonical, Some(visible_from_seq))) => {
                    this.enqueue_mirror_write(MirrorWrite::AddConversationMember {
                        conversation: canonical.clone(),
                        added_user_id: target_user_id,
                        visible_from_seq: *visible_from_seq,
                    })
                    .await
                }
                Some((canonical, None)) => {
                    this.enqueue_mirror_write(MirrorWrite::PutConversation(canonical.clone()))
                        .await
                }
                None => None,
            };
            drop(conv_guard);
            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "add_conversation_member",
                    format!("{conversation_id}:{target_user_id}"),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(updated.map(|(conv, _)| conv))
        })
        .await
    }

    pub async fn remove_conversation_member(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        target_user_id: Uuid,
    ) -> StorageResult<Option<Conversation>> {
        let this = self.clone();
        detached(async move {
            let conv_guard = this.lock_conversation(conversation_id).await;
            let t0 = Instant::now();
            let updated = this
                .postgres
                .remove_conversation_member(conversation_id, actor_id, target_user_id)
                .await?;
            let pg_elapsed = t0.elapsed();
            let pending = match updated.as_ref() {
                Some(canonical) => {
                    this.enqueue_mirror_write(MirrorWrite::RemoveConversationMember {
                        conversation: canonical.clone(),
                        removed_user_id: target_user_id,
                    })
                    .await
                }
                None => None,
            };
            drop(conv_guard);
            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "remove_conversation_member",
                    format!("{conversation_id}:{target_user_id}"),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(updated)
        })
        .await
    }

    pub async fn update_conversation(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        new_name: Option<&str>,
        share_history_with_new_members: Option<bool>,
    ) -> StorageResult<Option<Conversation>> {
        let this = self.clone();
        let new_name = new_name.map(str::to_string);
        detached(async move {
            let conv_guard = this.lock_conversation(conversation_id).await;
            let t0 = Instant::now();
            let updated = this
                .postgres
                .update_conversation(
                    conversation_id,
                    actor_id,
                    new_name.as_deref(),
                    share_history_with_new_members,
                )
                .await?;
            let pg_elapsed = t0.elapsed();
            let pending = match updated.as_ref() {
                Some(canonical) => {
                    this.enqueue_mirror_write(MirrorWrite::PutConversation(canonical.clone()))
                        .await
                }
                None => None,
            };
            drop(conv_guard);
            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "update_conversation",
                    conversation_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(updated)
        })
        .await
    }

    pub async fn rename_conversation(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        new_name: &str,
    ) -> StorageResult<Option<Conversation>> {
        self.update_conversation(conversation_id, actor_id, Some(new_name), None)
            .await
    }

    pub async fn get_conversation(&self, id: Uuid) -> StorageResult<Option<Conversation>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_conversation(id).await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read("get_conversation", || id.to_string(), pg_elapsed, &pg_val, move |e| {
            ops::get_conversation(e, id)
        })
        .await;
        Ok(pg_val)
    }

    pub async fn list_user_conversations(&self, user_id: Uuid) -> StorageResult<Vec<Conversation>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_user_conversations(user_id).await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "list_user_conversations",
            || user_id.to_string(),
            pg_elapsed,
            &pg_val,
            move |e| ops::list_user_conversations(e, user_id),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn list_user_conversation_summaries(
        &self,
        user_id: Uuid,
    ) -> StorageResult<Vec<ConversationSummary>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .list_user_conversation_summaries(user_id)
            .await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "list_user_conversation_summaries",
            || user_id.to_string(),
            pg_elapsed,
            &pg_val,
            move |e| ops::list_user_conversation_summaries(e, user_id),
        )
        .await;
        self.decrypt_summaries(pg_val)
    }

    /// Monotonically advances `user_id`'s read cursor in `conversation_id` (clamped to
    /// `conversation.last_seq`). Only strictly advancing updates are mirrored into `db-engine`.
    pub async fn mark_conversation_read(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
        seq: i64,
    ) -> StorageResult<Option<ReadCursorUpdate>> {
        let this = self.clone();
        detached(async move {
            let conv_guard = this.lock_conversation(conversation_id).await;
            let t0 = Instant::now();
            let update = this
                .postgres
                .mark_conversation_read(conversation_id, user_id, seq)
                .await?;
            let pg_elapsed = t0.elapsed();

            let pending = match update.as_ref() {
                Some(u) if u.advanced => {
                    this.enqueue_mirror_write(MirrorWrite::PutReadCursor(u.cursor.clone()))
                        .await
                }
                _ => None,
            };
            drop(conv_guard);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "mark_conversation_read",
                    format!("{conversation_id}:{user_id}"),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(update)
        })
        .await
    }

    pub async fn get_read_cursor(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<ReadCursor>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .get_read_cursor(conversation_id, user_id)
            .await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "get_read_cursor",
            || format!("{conversation_id}:{user_id}"),
            pg_elapsed,
            &pg_val,
            move |e| ops::get_read_cursor(e, conversation_id, user_id),
        )
        .await;
        Ok(pg_val)
    }

    // ---- Messages ----

    pub async fn create_message(
        &self,
        new_msg: &NewMessage,
    ) -> StorageResult<(Message, Vec<Uuid>)> {
        let this = self.clone();
        let mut stored_msg = new_msg.clone();
        if let Some(ref cipher) = this.cipher {
            stored_msg.body = cipher
                .encrypt_message_body(stored_msg.id, stored_msg.conversation_id, &stored_msg.body)
                .map_err(StorageError::Encryption)?;
        } else {
            stored_msg.body = crate::crypto::encode_plaintext_body_for_storage(&stored_msg.body);
        }
        detached(async move {
            let conv_guard = this.lock_conversation(stored_msg.conversation_id).await;
            let t0 = Instant::now();
            let (canonical, members) = this.postgres.create_message(&stored_msg).await?;
            let pg_elapsed = t0.elapsed();
            let pending = this
                .enqueue_mirror_write(MirrorWrite::PutMessage(canonical.clone()))
                .await;
            drop(conv_guard);
            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "create_message",
                    canonical.id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok((this.decrypt_message(canonical)?, members))
        })
        .await
    }

    pub async fn get_message(&self, id: Uuid) -> StorageResult<Option<Message>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_message(id).await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read("get_message", || id.to_string(), pg_elapsed, &pg_val, move |e| {
            ops::get_message(e, id)
        })
        .await;
        pg_val.map(|m| self.decrypt_message(m)).transpose()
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
        self.shadow_read(
            "list_messages",
            || format!("{conversation_id}:after={after_seq}:limit={limit}"),
            pg_elapsed,
            &pg_val,
            move |e| ops::list_messages(e, conversation_id, after_seq, limit),
        )
        .await;
        self.decrypt_messages(pg_val)
    }

    /// Returns up to `limit` of the newest messages with `seq < before_seq`,
    /// ordered by `seq ASC`.
    pub async fn list_messages_before(
        &self,
        conversation_id: Uuid,
        before_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .list_messages_before(conversation_id, before_seq, limit)
            .await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "list_messages_before",
            || format!("{conversation_id}:before={before_seq}:limit={limit}"),
            pg_elapsed,
            &pg_val,
            move |e| ops::list_messages_before(e, conversation_id, before_seq, limit),
        )
        .await;
        self.decrypt_messages(pg_val)
    }

    /// Lists messages in `conversation_id` visible to `viewer_id` with
    /// `seq > MAX(after_seq, member.visible_from_seq)`, ordered ascending by `seq`.
    pub async fn list_messages_for_user(
        &self,
        conversation_id: Uuid,
        viewer_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .list_messages_for_user(conversation_id, viewer_id, after_seq, limit)
            .await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "list_messages",
            || format!("{conversation_id}:viewer={viewer_id}:after={after_seq}:limit={limit}"),
            pg_elapsed,
            &pg_val,
            move |e| ops::list_messages_for_user(e, conversation_id, viewer_id, after_seq, limit),
        )
        .await;
        self.decrypt_messages(pg_val)
    }

    /// Returns up to `limit` of the newest messages visible to `viewer_id` with
    /// `member.visible_from_seq < seq < before_seq`, ordered ascending by `seq`.
    pub async fn list_messages_before_for_user(
        &self,
        conversation_id: Uuid,
        viewer_id: Uuid,
        before_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .list_messages_before_for_user(conversation_id, viewer_id, before_seq, limit)
            .await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "list_messages_before",
            || format!("{conversation_id}:viewer={viewer_id}:before={before_seq}:limit={limit}"),
            pg_elapsed,
            &pg_val,
            move |e| {
                ops::list_messages_before_for_user(e, conversation_id, viewer_id, before_seq, limit)
            },
        )
        .await;
        self.decrypt_messages(pg_val)
    }

    pub async fn get_member_visible_from_seq(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .get_member_visible_from_seq(conversation_id, user_id)
            .await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "get_member_visible_from_seq",
            || format!("{conversation_id}:{user_id}"),
            pg_elapsed,
            &pg_val,
            move |e| ops::get_member_visible_from_seq(e, conversation_id, user_id),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn get_attachment_max_message_seq(
        &self,
        conversation_id: Uuid,
        attachment_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .get_attachment_max_message_seq(conversation_id, attachment_id)
            .await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "get_attachment_max_message_seq",
            || format!("{conversation_id}:{attachment_id}"),
            pg_elapsed,
            &pg_val,
            move |e| ops::get_attachment_max_message_seq(e, conversation_id, attachment_id),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn list_undelivered_messages(&self, recipient_id: Uuid) -> StorageResult<Vec<Message>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_undelivered_messages(recipient_id).await?;
        let pg_elapsed = t0.elapsed();
        self.shadow_read(
            "list_undelivered_messages",
            || recipient_id.to_string(),
            pg_elapsed,
            &pg_val,
            move |e| ops::list_undelivered_messages(e, recipient_id),
        )
        .await;
        self.decrypt_messages(pg_val)
    }

    /// Marks a message delivered. `newly_delivered` is `true` only for the call that
    /// actually transitioned `delivered_at` from `NULL`; only that transition is
    /// mirrored into `db-engine` (repeat calls are no-ops on both sides).
    pub async fn mark_message_delivered(
        &self,
        message_id: Uuid,
        delivered_at: OffsetDateTime,
    ) -> StorageResult<Option<DeliveryUpdate>> {
        let this = self.clone();
        detached(async move {
            let t0 = Instant::now();
            let update = this
                .postgres
                .mark_message_delivered(message_id, delivered_at)
                .await?;
            let pg_elapsed = t0.elapsed();

            if let Some(ref update) = update
                && update.newly_delivered
            {
                let msg = &update.message;
                this.mirror_write(
                    "mark_message_delivered",
                    msg.id.to_string(),
                    pg_elapsed,
                    MirrorWrite::MarkDelivered {
                        message_id: msg.id,
                        delivered_at: msg.delivered_at.unwrap_or(delivered_at),
                    },
                )
                .await;
            }
            match update {
                Some(mut u) => {
                    u.message = this.decrypt_message(u.message)?;
                    Ok(Some(u))
                }
                None => Ok(None),
            }
        })
        .await
    }

    // ---- Attachments ----

    pub async fn create_attachment(&self, att: Attachment) -> StorageResult<AttachmentMeta> {
        self.create_attachment_with_quota(att, 0).await
    }

    pub async fn create_attachment_with_quota(
        &self,
        mut att: Attachment,
        max_total_bytes: u64,
    ) -> StorageResult<AttachmentMeta> {
        let this = self.clone();
        if let Some(ref cipher) = this.cipher {
            att.data = cipher
                .encrypt_attachment_bytes(att.meta.id, att.meta.conversation_id, &att.data)
                .map_err(StorageError::Encryption)?;
        }
        detached(async move {
            let t0 = Instant::now();
            let meta = this
                .postgres
                .create_attachment_with_quota(&att, max_total_bytes)
                .await?;
            let pg_elapsed = t0.elapsed();

            this.mirror_write(
                "create_attachment",
                meta.id.to_string(),
                pg_elapsed,
                MirrorWrite::PutAttachment(att),
            )
            .await;
            Ok(meta)
        })
        .await
    }

    pub async fn get_attachment_meta(&self, id: Uuid) -> StorageResult<Option<AttachmentMeta>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_attachment_meta(id).await?;
        let pg_elapsed = t0.elapsed();

        self.shadow_read(
            "get_attachment_meta",
            || id.to_string(),
            pg_elapsed,
            &pg_val,
            move |engine| ops::get_attachment_meta(engine, id),
        )
        .await;
        Ok(pg_val)
    }

    /// Reads an attachment from PostgreSQL and shadow-verifies both metadata and
    /// exact byte-for-byte stored payload equality against `db-engine` before
    /// decrypting for the caller. Raw bytes are always redacted in discrepancy telemetry.
    pub async fn get_attachment(&self, id: Uuid) -> StorageResult<Option<Attachment>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_attachment(id).await?;
        let pg_elapsed = t0.elapsed();

        if self.mode.verifies_reads() {
            let (mut custom_res, mut custom_elapsed) = self
                .custom_db
                .read_timed(move |engine| ops::get_attachment(engine, id))
                .await;
            if let Ok(ref custom_val) = custom_res
                && *custom_val != pg_val
            {
                // Fast-path lock-free reads can briefly observe pre-write state in
                // Async mode or during concurrent Sync writes; flush and retry once
                // before recording a discrepancy.
                let _ = self.custom_db.flush().await;
                let (retry_res, retry_elapsed) = self
                    .custom_db
                    .read_timed(move |engine| ops::get_attachment(engine, id))
                    .await;
                custom_res = retry_res;
                custom_elapsed = retry_elapsed;
            }
            match (custom_res, custom_elapsed) {
                (Ok(custom_val), custom_elapsed) => {
                    let mut guard = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    guard.reads_checked += 1;
                    guard.total_pg_read_us += pg_elapsed.as_micros();
                    guard.total_custom_read_us += custom_elapsed.as_micros();
                    if custom_val == pg_val {
                        guard.reads_matched += 1;
                    } else {
                        guard.read_mismatches += 1;
                        let pg_summary = pg_val.as_ref().map(redacted_attachment_summary);
                        let custom_summary = custom_val.as_ref().map(redacted_attachment_summary);
                        tracing::warn!(
                            operation = "get_attachment",
                            key = %id,
                            "custom db attachment differed from postgres"
                        );
                        guard.push_discrepancy(DiscrepancyEvent {
                            timestamp: utc_now_micros(),
                            operation: "get_attachment".into(),
                            kind: DiscrepancyKind::ReadMismatch,
                            key_or_id: id.to_string(),
                            details: "custom db attachment metadata or raw bytes differed from postgres"
                                .into(),
                            postgres_value: pg_summary,
                            custom_db_value: custom_summary,
                        });
                    }
                }
                (Err(err), custom_elapsed) => {
                    let mut guard = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    guard.reads_checked += 1;
                    guard.read_errors += 1;
                    guard.total_pg_read_us += pg_elapsed.as_micros();
                    guard.total_custom_read_us += custom_elapsed.as_micros();
                    tracing::warn!(
                        operation = "get_attachment",
                        key = %id,
                        error = %err,
                        "custom db shadow read failed"
                    );
                    guard.push_discrepancy(DiscrepancyEvent {
                        timestamp: utc_now_micros(),
                        operation: "get_attachment".into(),
                        kind: DiscrepancyKind::ReadError,
                        key_or_id: id.to_string(),
                        details: err.to_string(),
                        postgres_value: pg_val.as_ref().map(redacted_attachment_summary),
                        custom_db_value: None,
                    });
                }
            }
        }

        pg_val.map(|att| self.decrypt_attachment(att)).transpose()
    }

    fn decrypt_message(&self, mut msg: Message) -> StorageResult<Message> {
        msg.body = decrypt_message_body_opt(
            self.cipher.as_ref(),
            msg.id,
            msg.conversation_id,
            &msg.body,
        )
        .map_err(StorageError::Encryption)?;
        Ok(msg)
    }

    fn decrypt_messages(&self, msgs: Vec<Message>) -> StorageResult<Vec<Message>> {
        msgs.into_iter().map(|m| self.decrypt_message(m)).collect()
    }

    fn decrypt_summaries(
        &self,
        summaries: Vec<ConversationSummary>,
    ) -> StorageResult<Vec<ConversationSummary>> {
        summaries
            .into_iter()
            .map(|mut s| {
                s.last_message = s
                    .last_message
                    .map(|m| self.decrypt_message(m))
                    .transpose()?;
                Ok(s)
            })
            .collect()
    }

    fn decrypt_attachment(&self, mut att: Attachment) -> StorageResult<Attachment> {
        att.data = decrypt_attachment_bytes_opt(
            self.cipher.as_ref(),
            att.meta.id,
            att.meta.conversation_id,
            &att.data,
        )
        .map_err(StorageError::Encryption)?;
        Ok(att)
    }

    // ---- Full 1-to-1 Parity Audit ----

    /// Performs an exhaustive 1-to-1 comparison of every user, session,
    /// conversation, message, read cursor, and binary attachment — plus the custom
    /// DB secondary indexes (`user_by_name`, `user_convs`, `user_undelivered`) —
    /// between PostgreSQL and `db-engine`.
    ///
    /// Only one audit may run at a time; a concurrent call fails fast with
    /// `StorageError::InvalidInput("audit already in progress")`. Message bodies,
    /// raw image bytes, and session tokens are redacted from the report.
    pub async fn run_full_audit(&self) -> StorageResult<AuditReport> {
        let _permit = self
            .audit_permit
            .try_acquire()
            .map_err(|_| StorageError::InvalidInput("audit already in progress".into()))?;

        if !self.mode.mirrors_writes() {
            return Err(StorageError::InvalidInput(
                "custom db mirroring is disabled; nothing to audit".into(),
            ));
        }

        // Make sure every mirrored write enqueued before the audit (e.g. in Async
        // mode) has been applied, so we don't report in-flight writes as drift.
        self.custom_db.flush().await?;

        let mut discrepancies = Vec::new();

        // 1. Users (including Argon2id password_hash; redacted in snapshots)
        // Flush after each Postgres read so lock-free custom DB reads observe
        // every mirrored write already enqueued before that Postgres snapshot.
        let pg_creds = self.postgres.list_user_credentials().await?;
        self.custom_db.flush().await?;
        let custom_creds = self.custom_db.list_user_credentials().await?;
        compare_maps(
            "user",
            pg_creds.iter().map(|u| (u.user.id.to_string(), u)).collect(),
            custom_creds
                .iter()
                .map(|u| (u.user.id.to_string(), u))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );
        let pg_users: Vec<User> = pg_creds.iter().map(|c| c.user.clone()).collect();

        // 2. Sessions (compared by full token; tokens are redacted in all output)
        let pg_sessions = self.postgres.list_sessions().await?;
        self.custom_db.flush().await?;
        let custom_sessions = self.custom_db.list_sessions().await?;
        compare_maps(
            "session",
            pg_sessions.iter().map(|s| (s.token.clone(), s)).collect(),
            custom_sessions.iter().map(|s| (s.token.clone(), s)).collect(),
            redact_token,
            &mut discrepancies,
        );

        // 3. Conversations
        let pg_convs = self.postgres.list_all_conversations().await?;
        self.custom_db.flush().await?;
        let custom_convs = self.custom_db.list_all_conversations().await?;
        compare_maps(
            "conversation",
            pg_convs.iter().map(|c| (c.id.to_string(), c)).collect(),
            custom_convs.iter().map(|c| (c.id.to_string(), c)).collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 4. Messages
        let pg_msgs = self.postgres.list_all_messages().await?;
        self.custom_db.flush().await?;
        let custom_msgs = self.custom_db.list_all_messages().await?;
        compare_maps(
            "message",
            pg_msgs.iter().map(|m| (m.id.to_string(), m)).collect(),
            custom_msgs.iter().map(|m| (m.id.to_string(), m)).collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 5. Read cursors
        let pg_cursors = self.postgres.list_all_read_cursors().await?;
        self.custom_db.flush().await?;
        let custom_cursors = self.custom_db.list_all_read_cursors().await?;
        compare_maps(
            "read_cursor",
            pg_cursors
                .iter()
                .map(|c| (format!("{}:{}", c.conversation_id, c.user_id), c))
                .collect(),
            custom_cursors
                .iter()
                .map(|c| (format!("{}:{}", c.conversation_id, c.user_id), c))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 5b. Member history visibility cutoffs (`visible_from_seq`)
        let pg_visibilities = self.postgres.list_all_member_visibilities().await?;
        self.custom_db.flush().await?;
        let custom_visibilities = self.custom_db.list_all_member_visibilities().await?;
        compare_maps(
            "member_visibility",
            pg_visibilities
                .iter()
                .map(|v| (format!("{}:{}", v.conversation_id, v.user_id), v))
                .collect(),
            custom_visibilities
                .iter()
                .map(|v| (format!("{}:{}", v.conversation_id, v.user_id), v))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 6. Attachments (metadata + exact raw stored byte-for-byte comparison + decrypted SHA-256)
        let pg_att_metas = self.postgres.list_all_attachment_metas().await?;
        self.custom_db.flush().await?;
        let custom_att_metas = self.custom_db.list_all_attachment_metas().await?;
        compare_maps(
            "attachment",
            pg_att_metas.iter().map(|a| (a.id.to_string(), a)).collect(),
            custom_att_metas
                .iter()
                .map(|a| (a.id.to_string(), a))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );
        for meta in &pg_att_metas {
            let pg_att = self.postgres.get_attachment(meta.id).await?;
            let custom_att = self.custom_db.get_attachment(meta.id).await;
            match (pg_att, custom_att) {
                (Some(pg), Ok(Some(custom))) => {
                    let decrypted_hash_matches = match decrypt_attachment_bytes_opt(
                        self.cipher.as_ref(),
                        pg.meta.id,
                        pg.meta.conversation_id,
                        &pg.data,
                    ) {
                        Ok(plain) => sha256_hex(&plain) == pg.meta.sha256,
                        Err(_) => false,
                    };
                    if pg.data != custom.data || !decrypted_hash_matches {
                        discrepancies.push(AuditDiscrepancy {
                            entity_type: "attachment".into(),
                            entity_id: meta.id.to_string(),
                            issue: "attachment raw bytes or SHA-256 mismatch".into(),
                            postgres_value: Some(redacted_attachment_summary(&pg)),
                            custom_db_value: Some(redacted_attachment_summary(&custom)),
                        });
                    }
                }
                (Some(pg), Ok(None)) => {
                    // Metadata discrepancy already recorded if meta was missing, but guard data-only drift.
                    if custom_att_metas.iter().any(|m| m.id == meta.id) {
                        discrepancies.push(AuditDiscrepancy {
                            entity_type: "attachment".into(),
                            entity_id: meta.id.to_string(),
                            issue: "attachment raw bytes missing in custom db".into(),
                            postgres_value: Some(redacted_attachment_summary(&pg)),
                            custom_db_value: None,
                        });
                    }
                }
                (Some(pg), Err(err)) => {
                    discrepancies.push(AuditDiscrepancy {
                        entity_type: "attachment".into(),
                        entity_id: meta.id.to_string(),
                        issue: format!("custom db attachment read error: {err}"),
                        postgres_value: Some(redacted_attachment_summary(&pg)),
                        custom_db_value: None,
                    });
                }
                (None, _) => {}
            }
        }

        // 7. Secondary indexes
        self.audit_secondary_indexes(&pg_users, &pg_convs, &pg_msgs, &mut discrepancies)
            .await?;

        let in_sync = discrepancies.is_empty();
        if discrepancies.len() > MAX_AUDIT_DISCREPANCIES {
            let omitted = discrepancies.len() - MAX_AUDIT_DISCREPANCIES;
            discrepancies.truncate(MAX_AUDIT_DISCREPANCIES);
            discrepancies.push(AuditDiscrepancy {
                entity_type: "audit".into(),
                entity_id: "truncated".into(),
                issue: format!("{omitted} additional discrepancies omitted"),
                postgres_value: None,
                custom_db_value: None,
            });
        }

        Ok(AuditReport {
            checked_at: utc_now_micros(),
            in_sync,
            users_checked: pg_users.len(),
            sessions_checked: pg_sessions.len(),
            conversations_checked: pg_convs.len(),
            messages_checked: pg_msgs.len(),
            attachments_checked: pg_att_metas.len(),
            discrepancies,
        })
    }

    async fn audit_secondary_indexes(
        &self,
        pg_users: &[User],
        pg_convs: &[Conversation],
        pg_msgs: &[Message],
        out: &mut Vec<AuditDiscrepancy>,
    ) -> StorageResult<()> {
        let user_ids: Vec<Uuid> = pg_users.iter().map(|u| u.id).collect();

        // user_by_name:{username} -> user id
        let indexed_ids = self
            .custom_db
            .verify_user_by_name(pg_users.iter().map(|u| u.username.clone()).collect())
            .await?;
        for (user, indexed) in pg_users.iter().zip(indexed_ids) {
            if indexed != Some(user.id) {
                out.push(AuditDiscrepancy {
                    entity_type: "user_by_name_index".into(),
                    entity_id: user.id.to_string(),
                    issue: match indexed {
                        None => "username index entry missing in custom db".into(),
                        Some(_) => "username index points at a different user id".into(),
                    },
                    postgres_value: Some(serde_json::json!({
                        "username": user.username,
                        "user_id": user.id,
                    })),
                    custom_db_value: indexed.map(|id| serde_json::json!({ "user_id": id })),
                });
            }
        }

        // user_convs:{user_id} -> conversation ids
        let mut pg_user_convs: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
        for conv in pg_convs {
            for &member in &conv.members {
                pg_user_convs.entry(member).or_default().insert(conv.id);
            }
        }
        let custom_user_convs = self.custom_db.list_user_convs_index(user_ids.clone()).await?;
        for (&user_id, custom) in user_ids.iter().zip(custom_user_convs) {
            let expected = pg_user_convs.remove(&user_id).unwrap_or_default();
            compare_index("user_convs_index", user_id, expected, custom, out);
        }

        // user_undelivered:{user_id} -> undelivered message ids
        let mut pg_undelivered: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
        for msg in pg_msgs {
            if let Some(recipient_id) = msg.recipient_id
                && msg.delivered_at.is_none()
            {
                pg_undelivered.entry(recipient_id).or_default().insert(msg.id);
            }
        }
        let custom_undelivered = self.custom_db.list_undelivered_index(user_ids.clone()).await?;
        for (&user_id, custom) in user_ids.iter().zip(custom_undelivered) {
            let expected = pg_undelivered.remove(&user_id).unwrap_or_default();
            compare_index("user_undelivered_index", user_id, expected, custom, out);
        }

        Ok(())
    }

    // ---- Internal mirroring helpers ----

    /// Acquires the per-conversation ordering lock so PostgreSQL commit order and
    /// `db-engine` FIFO enqueue order are identical for every conversation.
    ///
    /// Uses weak references in `conv_locks` with drop-time cleanup and periodic
    /// pruning so idle conversations never leak memory.
    async fn lock_conversation(&self, conversation_id: Uuid) -> ConvLockGuard {
        let mutex = {
            let mut map = self.conv_locks.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= 1024 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            if let Some(existing) = map.get(&conversation_id).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(conversation_id, Arc::downgrade(&fresh));
                fresh
            }
        };
        let guard = mutex.lock_owned().await;
        ConvLockGuard {
            conversation_id,
            locks: Arc::clone(&self.conv_locks),
            guard: Some(guard),
        }
    }

    /// Serializes per-user session and credential mutations so PostgreSQL commit
    /// order and `db-engine` FIFO enqueue order stay identical for every user.
    async fn lock_user(&self, user_id: Uuid) -> ConvLockGuard {
        let mutex = {
            let mut map = self.user_locks.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= 1024 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            if let Some(existing) = map.get(&user_id).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(user_id, Arc::downgrade(&fresh));
                fresh
            }
        };
        let guard = mutex.lock_owned().await;
        ConvLockGuard {
            conversation_id: user_id,
            locks: Arc::clone(&self.user_locks),
            guard: Some(guard),
        }
    }

    /// Enqueues a mirrored write onto the `db-engine` FIFO channel without waiting
    /// for disk fsync. Returns `None` when mirroring is disabled.
    async fn enqueue_mirror_write(&self, write: MirrorWrite) -> Option<PendingWrite> {
        if !self.mode.mirrors_writes() {
            return None;
        }
        let mut pending = self.custom_db.submit_write(write);
        pending.ensure_enqueued().await;
        Some(pending)
    }

    /// Awaits (or spawns, in `Async` mode) completion of an already-enqueued
    /// mirrored write and records its outcome in telemetry.
    async fn finish_mirror_write(
        &self,
        operation: &'static str,
        key_or_id: String,
        pg_elapsed: Duration,
        pending: PendingWrite,
    ) {
        if self.mode == MirrorMode::Async && pending.is_enqueued() {
            let telemetry = Arc::clone(&self.telemetry);
            tokio::spawn(async move {
                let (res, custom_elapsed) = pending.wait().await;
                record_write(&telemetry, operation, key_or_id, pg_elapsed, custom_elapsed, res);
            });
        } else {
            let (res, custom_elapsed) = pending.wait().await;
            record_write(&self.telemetry, operation, key_or_id, pg_elapsed, custom_elapsed, res);
        }
    }

    /// Submits a mirrored write and records its outcome in telemetry.
    ///
    /// Callers run inside a detached task (see [`detached`]), and the write is
    /// enqueued onto the FIFO worker synchronously whenever the queue has room, so
    /// request cancellation cannot drop it. In `Async` mode we return as soon as
    /// the write is enqueued; if the queue is saturated we fall back to waiting
    /// (backpressure) so ordering is preserved and nothing is silently dropped.
    async fn mirror_write(
        &self,
        operation: &'static str,
        key_or_id: String,
        pg_elapsed: Duration,
        write: MirrorWrite,
    ) {
        if !self.mode.mirrors_writes() {
            return;
        }
        let pending = self.custom_db.submit_write(write);
        self.finish_mirror_write(operation, key_or_id, pg_elapsed, pending)
            .await;
    }

    /// Runs `f` concurrently against the shared custom DB `Engine` handle and
    /// verifies its result against the PostgreSQL value (only in modes that verify reads).
    async fn shadow_read<T, K, F>(
        &self,
        operation: &'static str,
        key_or_id: K,
        pg_elapsed: Duration,
        pg_val: &T,
        f: F,
    ) where
        T: PartialEq + Serialize + Send + 'static,
        K: FnOnce() -> String,
        F: Fn(&Engine) -> StorageResult<T> + Clone + Send + 'static,
    {
        if !self.mode.verifies_reads() {
            return;
        }
        let (mut custom_res, mut custom_elapsed) = self.custom_db.read_timed(f.clone()).await;
        if let Ok(ref custom_val) = custom_res
            && custom_val != pg_val
        {
            // Fast-path lock-free reads can briefly observe pre-write state in
            // `MirrorMode::Async` (read-after-write before the worker applies
            // the enqueued job), during concurrent `MirrorMode::Sync` writes
            // (committed to PG while queued for `fsync`), or across a concurrent
            // multi-key `WriteBatch`. Flush pending writes and retry once before
            // recording a discrepancy.
            let _ = self.custom_db.flush().await;
            let (retry_res, retry_elapsed) = self.custom_db.read_timed(f).await;
            custom_res = retry_res;
            custom_elapsed = retry_elapsed;
        }
        verify_read(
            &self.telemetry,
            operation,
            key_or_id(),
            pg_elapsed,
            pg_val,
            custom_elapsed,
            custom_res,
        );
    }
}

/// Normalizes a `Session`'s timestamps to UTC microsecond precision and ensures
/// `expires_at` is populated so PostgreSQL and `db-engine` always store identical values.
fn normalize_session_for_storage(session: &Session) -> Session {
    let created_at = truncate_to_utc_micros(session.created_at);
    let last_seen_at = truncate_to_utc_micros(session.last_seen_at);
    let expires_at = Some(
        session
            .expires_at
            .map(truncate_to_utc_micros)
            .unwrap_or_else(|| created_at + time::Duration::days(30)),
    );
    Session {
        id: session.id,
        token: session.token.clone(),
        user_id: session.user_id,
        user_agent: session.user_agent.clone(),
        created_at,
        last_seen_at,
        expires_at,
    }
}

/// Runs a write future as a detached Tokio task and awaits it. If the caller's
/// future is dropped (e.g. client disconnect), the task still runs to completion,
/// so a committed PostgreSQL write is always followed by its mirror submission.
async fn detached<F, T>(fut: F) -> StorageResult<T>
where
    F: Future<Output = StorageResult<T>> + Send + 'static,
    T: Send + 'static,
{
    tokio::spawn(fut)
        .await
        .map_err(|e| StorageError::Join(e.to_string()))?
}

fn record_write(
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
fn redacted_attachment_summary(att: &Attachment) -> serde_json::Value {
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

fn verify_read<T: PartialEq + Serialize>(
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

fn compare_maps<T: PartialEq + Serialize>(
    entity_type: &str,
    pg_map: HashMap<String, &T>,
    custom_map: HashMap<String, &T>,
    display_id: impl Fn(&str) -> String,
    out: &mut Vec<AuditDiscrepancy>,
) {
    for (id, pg_item) in &pg_map {
        match custom_map.get(id) {
            None => out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: display_id(id),
                issue: "missing in custom db".into(),
                postgres_value: snapshot(pg_item),
                custom_db_value: None,
            }),
            Some(custom_item) if pg_item != custom_item => out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: display_id(id),
                issue: "value mismatch between postgres and custom db".into(),
                postgres_value: snapshot(pg_item),
                custom_db_value: snapshot(custom_item),
            }),
            Some(_) => {}
        }
    }

    for (id, custom_item) in &custom_map {
        if !pg_map.contains_key(id) {
            out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: display_id(id),
                issue: "extra record in custom db not present in postgres".into(),
                postgres_value: None,
                custom_db_value: snapshot(custom_item),
            });
        }
    }
}

fn compare_index(
    entity_type: &str,
    user_id: Uuid,
    expected: BTreeSet<Uuid>,
    custom: Vec<Uuid>,
    out: &mut Vec<AuditDiscrepancy>,
) {
    let custom: BTreeSet<Uuid> = custom.into_iter().collect();
    if expected == custom {
        return;
    }
    let missing: Vec<Uuid> = expected.difference(&custom).copied().collect();
    let extra: Vec<Uuid> = custom.difference(&expected).copied().collect();
    out.push(AuditDiscrepancy {
        entity_type: entity_type.to_string(),
        entity_id: user_id.to_string(),
        issue: format!(
            "secondary index mismatch: {} missing, {} extra in custom db",
            missing.len(),
            extra.len()
        ),
        postgres_value: snapshot(&serde_json::json!({ "ids": expected, "missing_in_custom_db": missing })),
        custom_db_value: snapshot(&serde_json::json!({ "ids": custom, "extra_in_custom_db": extra })),
    });
}

// ---- Redaction / sanitization ----

/// Serializes `value` into a redacted, size-bounded JSON snapshot suitable for
/// telemetry and audit output: session tokens are redacted, message bodies are
/// replaced by their byte length, and anything larger than
/// [`MAX_SNAPSHOT_BYTES`] is replaced by a truncated preview.
fn snapshot<T: Serialize + ?Sized>(value: &T) -> Option<serde_json::Value> {
    let value = serde_json::to_value(value).ok()?;
    Some(bound_snapshot(sanitize_value(value)))
}

/// Recursively redacts sensitive fields (`token`, `body`, `password_hash`) from a JSON value.
pub fn sanitize_value(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let v = match (k.as_str(), v) {
                        ("token", Value::String(token)) => Value::String(redact_token(&token)),
                        ("body", Value::String(body)) => {
                            Value::String(format!("<redacted:{} bytes>", body.len()))
                        }
                        ("password_hash", Value::Null) => Value::Null,
                        ("password_hash", _) => Value::String("<redacted>".into()),
                        ("token" | "body", Value::Null) => Value::Null,
                        ("token" | "body", _) => Value::String("<redacted>".into()),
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
}

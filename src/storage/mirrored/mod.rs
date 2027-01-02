mod audit;
mod backfill;
mod e2ee;
mod reencrypt;
mod telemetry;

pub use backfill::BackfillSummary;
pub use telemetry::{MAX_AUDIT_DISCREPANCIES, MAX_SNAPSHOT_BYTES, redact_token, sanitize_value};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use db_engine::Engine;
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::crypto::{
    DataCipher, DataKeyRing, decrypt_attachment_bytes_opt, decrypt_attachment_bytes_opt_owned,
    decrypt_message_body_opt,
};
use crate::models::{
    Attachment, AttachmentMeta, Conversation, ConversationKind, ConversationSummary, Message,
    Session, User, UserCredentials, truncate_to_utc_micros, utc_now_micros,
};
use crate::storage::custom_db::{CustomDbStore, MirrorWrite, PendingWrite, ops};
use crate::storage::postgres::PostgresStore;
use crate::storage::{
    AttachmentAccess, DeliveredReceipt, DeliveryUpdate, DiscrepancyEvent, DiscrepancyKind,
    IfNoneMatch, MirrorMode, PasswordRotation, ReadCursorUpdate, StorageError, StorageResult,
    ValidatedMessageInput, ValidationStats,
};

use telemetry::{
    Telemetry, TelemetryState, record_write, redacted_attachment_summary, verify_read,
};

type KeyLockMap = Arc<Mutex<HashMap<Uuid, Weak<tokio::sync::Mutex<()>>>>>;

struct KeyLockGuard {
    key: Uuid,
    locks: KeyLockMap,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for KeyLockGuard {
    fn drop(&mut self) {
        // Release the async mutex before touching the map so waiters proceed
        // immediately, then prune the weak entry if no strong references remain.
        drop(self.guard.take());
        if let Ok(mut map) = self.locks.lock()
            && map.get(&self.key).is_some_and(|w| w.strong_count() == 0)
        {
            map.remove(&self.key);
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
#[derive(Debug, Clone)]
pub struct MirroredStore {
    postgres: PostgresStore,
    custom_db: CustomDbStore,
    mode: MirrorMode,
    key_ring: Option<DataKeyRing>,
    session_idle_ttl_days: u64,
    telemetry: Telemetry,
    maintenance_permit: Arc<Semaphore>,
    reencrypt_skipped_msgs: Arc<Mutex<HashSet<Uuid>>>,
    reencrypt_skipped_atts: Arc<Mutex<HashSet<Uuid>>>,
    conv_locks: KeyLockMap,
    user_locks: KeyLockMap,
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
            key_ring: None,
            session_idle_ttl_days: crate::config::DEFAULT_SESSION_IDLE_TTL_DAYS,
            telemetry: Arc::new(Mutex::new(TelemetryState::new(max_discrepancies))),
            maintenance_permit: Arc::new(Semaphore::new(1)),
            reencrypt_skipped_msgs: Arc::new(Mutex::new(HashSet::new())),
            reencrypt_skipped_atts: Arc::new(Mutex::new(HashSet::new())),
            conv_locks: Arc::new(Mutex::new(HashMap::new())),
            user_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Configures a key-versioned AES-256-GCM key ring for encryption at rest and key rotation.
    pub fn with_key_ring(mut self, key_ring: Option<DataKeyRing>) -> Self {
        self.key_ring = key_ring;
        self.reencrypt_skipped_msgs = Arc::new(Mutex::new(HashSet::new()));
        self.reencrypt_skipped_atts = Arc::new(Mutex::new(HashSet::new()));
        self
    }

    /// Enables or disables single-key AES-256-GCM encryption at rest (wrapped as key ID `"v1"`).
    pub fn with_cipher(mut self, cipher: Option<DataCipher>) -> Self {
        self.key_ring = cipher.map(DataKeyRing::from_legacy_cipher);
        self.reencrypt_skipped_msgs = Arc::new(Mutex::new(HashSet::new()));
        self.reencrypt_skipped_atts = Arc::new(Mutex::new(HashSet::new()));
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
        self.key_ring.is_some()
    }

    pub fn active_key_id(&self) -> Option<&str> {
        self.key_ring.as_ref().map(DataKeyRing::active_kid)
    }

    pub fn postgres(&self) -> &PostgresStore {
        &self.postgres
    }

    pub fn custom_db(&self) -> &CustomDbStore {
        &self.custom_db
    }

    /// Drains any in-flight maintenance operation (audit or re-encryption) up to a bounded
    /// timeout, drains every pending mirrored `db-engine` operation, then stops the worker
    /// thread and releases the custom DB file lock. Call once during graceful shutdown.
    pub async fn shutdown(&self) {
        const SHUTDOWN_MAINTENANCE_WAIT: Duration = Duration::from_secs(15);
        let _maintenance = match tokio::time::timeout(
            SHUTDOWN_MAINTENANCE_WAIT,
            self.maintenance_permit.acquire(),
        )
        .await
        {
            Ok(Ok(permit)) => Some(permit),
            Ok(Err(_)) => None,
            Err(_) => {
                tracing::warn!(
                    timeout_secs = SHUTDOWN_MAINTENANCE_WAIT.as_secs(),
                    "timed out waiting for in-flight maintenance task during shutdown; draining mirror queue"
                );
                None
            }
        };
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
        self.mirrored_read(
            "get_user_by_id",
            || id.to_string(),
            self.postgres.get_user_by_id(id),
            move |e| ops::get_user_by_id(e, id),
        )
        .await
    }

    pub async fn get_user_by_username(&self, username: &str) -> StorageResult<Option<User>> {
        let name = username.to_string();
        self.mirrored_read(
            "get_user_by_username",
            || username.to_string(),
            self.postgres.get_user_by_username(username),
            move |e| ops::get_user_by_username(e, &name),
        )
        .await
    }

    pub async fn get_user_credentials_by_username(
        &self,
        username: &str,
    ) -> StorageResult<Option<UserCredentials>> {
        let name = username.to_string();
        self.mirrored_read(
            "get_user_credentials_by_username",
            || username.to_string(),
            self.postgres.get_user_credentials_by_username(username),
            move |e| ops::get_user_credentials_by_username(e, &name),
        )
        .await
    }

    pub async fn list_users(&self) -> StorageResult<Vec<User>> {
        self.mirrored_read(
            "list_users",
            || "all".into(),
            self.postgres.list_users(),
            ops::list_users,
        )
        .await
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

    /// Atomically verifies `current_token_hash` (active and unexpired) and
    /// `expected_password_hash`, updates `user_id`'s password hash, deletes all existing
    /// sessions for `user_id`, and optionally inserts `new_session` in a single PostgreSQL
    /// transaction and a single `db-engine` `WriteBatch` under `lock_user(user_id)`.
    ///
    /// Returns `Ok(Some(revoked_count))` on success, or `Ok(None)` without mirroring to
    /// `db-engine` if the caller's session was revoked/expired or the password hash changed.
    pub async fn change_password_and_rotate_sessions(
        &self,
        params: PasswordRotation<'_>,
    ) -> StorageResult<Option<u64>> {
        let this = self.clone();
        let user_id = params.user_id;
        let caller_token_hash = params.current_token_hash.to_string();
        let expected_password_hash = params.expected_password_hash.to_string();
        let new_password_hash = params.new_password_hash.to_string();
        let new_session = params.new_session.map(normalize_session_for_storage);
        let now = truncate_to_utc_micros(params.now);
        let idle_cutoff = params.idle_cutoff.map(truncate_to_utc_micros);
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
                .change_password_and_rotate_sessions(PasswordRotation {
                    user_id,
                    current_token_hash: &caller_token_hash,
                    expected_password_hash: &expected_password_hash,
                    new_password_hash: &new_password_hash,
                    new_session: new_session.as_ref(),
                    now,
                    idle_cutoff,
                })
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
        let owned = token.to_string();
        self.mirrored_read(
            "get_session",
            || redact_token(token),
            self.postgres.get_session(token),
            move |e| ops::get_session(e, &owned),
        )
        .await
    }

    pub async fn get_session_with_user(&self, token: &str) -> StorageResult<Option<(Session, User)>> {
        let owned = token.to_string();
        self.mirrored_read(
            "get_session_with_user",
            || redact_token(token),
            self.postgres.get_session_with_user(token),
            move |e| ops::get_session_with_user(e, &owned),
        )
        .await
    }

    pub async fn list_user_sessions(&self, user_id: Uuid) -> StorageResult<Vec<Session>> {
        self.mirrored_read(
            "list_user_sessions",
            || user_id.to_string(),
            self.postgres.list_user_sessions(user_id),
            move |e| ops::list_user_sessions(e, user_id),
        )
        .await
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
                Some((canonical, Some((visible_from_seq, min_e2ee_epoch)))) => {
                    this.enqueue_mirror_write(MirrorWrite::AddConversationMember {
                        conversation: canonical.clone(),
                        added_user_id: target_user_id,
                        visible_from_seq: *visible_from_seq,
                        min_e2ee_epoch: *min_e2ee_epoch,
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
                Some(res) => {
                    this.enqueue_mirror_write(MirrorWrite::RemoveConversationMember {
                        conversation: res.conversation.clone(),
                        removed_user_id: target_user_id,
                        purged_envelopes: res.purged_envelopes.clone(),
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
            Ok(updated.map(|r| r.conversation))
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
        self.mirrored_read(
            "get_conversation",
            || id.to_string(),
            self.postgres.get_conversation(id),
            move |e| ops::get_conversation(e, id),
        )
        .await
    }

    pub async fn list_user_conversation_summaries(
        &self,
        user_id: Uuid,
    ) -> StorageResult<Vec<ConversationSummary>> {
        let pg_val = self
            .mirrored_read(
                "list_user_conversation_summaries",
                || user_id.to_string(),
                self.postgres.list_user_conversation_summaries(user_id),
                move |e| ops::list_user_conversation_summaries(e, user_id),
            )
            .await?;
        self.decrypt_summaries(pg_val)
    }

    /// Monotonically advances `user_id`'s read cursor in `conversation_id` (clamped to
    /// `conversation.last_seq`). Only strictly advancing updates acquire the conversation
    /// mirror lock and mirror into `db-engine`, so non-members and no-ops contend on zero locks.
    pub async fn mark_conversation_read(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
        seq: i64,
    ) -> StorageResult<Option<ReadCursorUpdate>> {
        let this = self.clone();
        detached(async move {
            let t0 = Instant::now();
            let update = this
                .postgres
                .mark_conversation_read(conversation_id, user_id, seq)
                .await?;
            let pg_elapsed = t0.elapsed();

            let pending = match update.as_ref() {
                Some(u) if u.advanced => {
                    let conv_guard = this.lock_conversation(conversation_id).await;
                    let pending = this
                        .enqueue_mirror_write(MirrorWrite::PutReadCursor(u.cursor.clone()))
                        .await;
                    drop(conv_guard);
                    pending
                }
                _ => None,
            };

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

    // ---- Messages ----

    fn encode_message_body_for_storage(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        plaintext: &str,
    ) -> StorageResult<String> {
        if let Some(ref key_ring) = self.key_ring {
            key_ring
                .encrypt_message_body(message_id, conversation_id, plaintext)
                .map_err(StorageError::Encryption)
        } else {
            Ok(crate::crypto::encode_plaintext_body_for_storage(plaintext))
        }
    }

    /// Validates conversation membership, direct/group recipient rules, and optional
    /// attachment ownership inside the PostgreSQL `FOR UPDATE` lock and mirrors the
    /// committed message into `db-engine` without redundant pre-flight reads or self-decryption.
    pub async fn create_message(
        &self,
        input: ValidatedMessageInput,
    ) -> StorageResult<(ConversationKind, Message, Vec<Uuid>)> {
        let this = self.clone();
        let plaintext_body = input.body;
        let stored_body = this.encode_message_body_for_storage(
            input.id,
            input.conversation_id,
            &plaintext_body,
        )?;
        let stored_input = ValidatedMessageInput {
            body: stored_body,
            ..input
        };
        detached(async move {
            let conv_guard = this.lock_conversation(stored_input.conversation_id).await;
            let t0 = Instant::now();
            let (kind, mut canonical, members) =
                this.postgres.create_message(&stored_input).await?;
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
            canonical.body = plaintext_body;
            Ok((kind, canonical, members))
        })
        .await
    }

    pub async fn get_message(&self, id: Uuid) -> StorageResult<Option<Message>> {
        let pg_val = self
            .mirrored_read(
                "get_message",
                || id.to_string(),
                self.postgres.get_message(id),
                move |e| ops::get_message(e, id),
            )
            .await?;
        pg_val.map(|m| self.decrypt_message(m)).transpose()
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
        let pg_val = self
            .mirrored_read(
                "list_messages",
                || format!("{conversation_id}:viewer={viewer_id}:after={after_seq}:limit={limit}"),
                self.postgres
                    .list_messages_for_user(conversation_id, viewer_id, after_seq, limit),
                move |e| ops::list_messages_for_user(e, conversation_id, viewer_id, after_seq, limit),
            )
            .await?;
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
        let pg_val = self
            .mirrored_read(
                "list_messages_before",
                || format!("{conversation_id}:viewer={viewer_id}:before={before_seq}:limit={limit}"),
                self.postgres.list_messages_before_for_user(
                    conversation_id,
                    viewer_id,
                    before_seq,
                    limit,
                ),
                move |e| {
                    ops::list_messages_before_for_user(
                        e,
                        conversation_id,
                        viewer_id,
                        before_seq,
                        limit,
                    )
                },
            )
            .await?;
        self.decrypt_messages(pg_val)
    }

    pub async fn get_member_visible_from_seq(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        self.mirrored_read(
            "get_member_visible_from_seq",
            || format!("{conversation_id}:{user_id}"),
            self.postgres
                .get_member_visible_from_seq(conversation_id, user_id),
            move |e| ops::get_member_visible_from_seq(e, conversation_id, user_id),
        )
        .await
    }

    pub async fn get_attachment_max_message_seq(
        &self,
        conversation_id: Uuid,
        attachment_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        self.mirrored_read(
            "get_attachment_max_message_seq",
            || format!("{conversation_id}:{attachment_id}"),
            self.postgres
                .get_attachment_max_message_seq(conversation_id, attachment_id),
            move |e| ops::get_attachment_max_message_seq(e, conversation_id, attachment_id),
        )
        .await
    }

    pub async fn list_undelivered_messages(&self, recipient_id: Uuid) -> StorageResult<Vec<Message>> {
        let pg_val = self
            .mirrored_read(
                "list_undelivered_messages",
                || recipient_id.to_string(),
                self.postgres.list_undelivered_messages(recipient_id),
                move |e| ops::list_undelivered_messages(e, recipient_id),
            )
            .await?;
        self.decrypt_messages(pg_val)
    }

    /// Marks a message delivered. `newly_delivered` is `true` only for the call that
    /// actually transitioned `delivered_at` from `NULL`; only that transition is
    /// mirrored into `db-engine` (repeat calls are no-ops on both sides). Acquires
    /// the conversation lock around mirror enqueue so `MarkDelivered` can never
    /// overtake an in-flight `PutMessage` from `create_message`.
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

            if let Some(u) = update
                && u.newly_delivered
            {
                let conv_guard = this.lock_conversation(u.conversation_id).await;
                let pending = this
                    .enqueue_mirror_write(MirrorWrite::MarkDelivered {
                        message_id,
                        delivered_at: u.delivered_at.unwrap_or(delivered_at),
                    })
                    .await;
                drop(conv_guard);
                if let Some(pending) = pending {
                    this.finish_mirror_write(
                        "mark_message_delivered",
                        message_id.to_string(),
                        pg_elapsed,
                        pending,
                    )
                    .await;
                }
            }
            Ok(update)
        })
        .await
    }

    /// Atomically marks a batch of undelivered messages for `recipient_id` delivered in
    /// PostgreSQL (1 RTT) and mirrors all newly transitioned messages into `db-engine`
    /// in 1 single `WriteBatch`, acquiring sorted per-conversation locks around mirror
    /// enqueue so `MarkDeliveredBatch` can never overtake an in-flight `PutMessage`.
    pub async fn mark_messages_delivered_batch(
        &self,
        recipient_id: Uuid,
        message_ids: &[Uuid],
        delivered_at: OffsetDateTime,
    ) -> StorageResult<Vec<DeliveredReceipt>> {
        if message_ids.is_empty() {
            return Ok(Vec::new());
        }
        let this = self.clone();
        let ids = message_ids.to_vec();
        detached(async move {
            let t0 = Instant::now();
            let receipts = this
                .postgres
                .mark_messages_delivered_batch(recipient_id, &ids, delivered_at)
                .await?;
            let pg_elapsed = t0.elapsed();

            if !receipts.is_empty() {
                let updates: Vec<(Uuid, OffsetDateTime)> = receipts
                    .iter()
                    .map(|r| (r.message_id, r.delivered_at))
                    .collect();
                let key = format!("batch:{}", updates.len());
                let conv_ids: BTreeSet<Uuid> =
                    receipts.iter().map(|r| r.conversation_id).collect();
                let mut conv_guards = Vec::with_capacity(conv_ids.len());
                for conv_id in conv_ids {
                    conv_guards.push(this.lock_conversation(conv_id).await);
                }
                let pending = this
                    .enqueue_mirror_write(MirrorWrite::MarkDeliveredBatch(updates))
                    .await;
                drop(conv_guards);
                if let Some(pending) = pending {
                    this.finish_mirror_write(
                        "mark_messages_delivered_batch",
                        key,
                        pg_elapsed,
                        pending,
                    )
                    .await;
                }
            }
            Ok(receipts)
        })
        .await
    }

    // ---- Attachments ----

    /// Offload attachment hashing/encryption/decryption to Tokio's blocking pool at or above
    /// 64 KiB so multi-MiB image uploads/downloads never stall the async runtime workers.
    const ATTACHMENT_CRYPTO_OFFLOAD_BYTES: usize = 64 * 1024;

    /// Computes SHA-256 and optional AES-256-GCM encryption directly from incoming `Bytes`
    /// (avoiding an extra multi-MiB `body.to_vec()` copy when encryption is enabled, and
    /// keeping the payload hot in L2/L3 cache across SHA-256 -> AES-GCM inside one
    /// `spawn_blocking` task for payloads >= 64 KiB), then atomically persists the attachment
    /// in PostgreSQL and mirrors it 1-for-1 into `db-engine`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_attachment_from_bytes_with_quota(
        &self,
        id: Uuid,
        conversation_id: Uuid,
        uploader_id: Uuid,
        content_type: String,
        filename: String,
        created_at: OffsetDateTime,
        body: axum::body::Bytes,
        max_total_bytes: u64,
    ) -> StorageResult<AttachmentMeta> {
        let byte_size = i64::try_from(body.len())
            .map_err(|_| StorageError::InvalidInput("image size overflow".into()))?;
        let key_ring = self.key_ring.clone();
        const PARALLEL_CRYPTO_BYTES: usize = 256 * 1024;
        let (sha256, data) = if byte_size as usize >= PARALLEL_CRYPTO_BYTES
            && let Some(ring) = key_ring
        {
            let body_for_hash = body.clone();
            let hash_fut = tokio::task::spawn_blocking(move || crate::models::sha256_hex(&body_for_hash));
            let enc_fut = tokio::task::spawn_blocking(move || {
                ring.encrypt_attachment_bytes(id, conversation_id, &body)
                    .map_err(StorageError::Encryption)
            });
            let (hash_res, enc_res) = tokio::join!(hash_fut, enc_fut);
            let sha256 = hash_res
                .map_err(|e| StorageError::Join(format!("attachment hash task panicked: {e}")))?;
            let data = enc_res
                .map_err(|e| StorageError::Join(format!("attachment encrypt task panicked: {e}")))??;
            (sha256, data)
        } else {
            let prepare = move || -> StorageResult<(String, Vec<u8>)> {
                let sha256 = crate::models::sha256_hex(&body);
                let data = if let Some(ref ring) = key_ring {
                    ring.encrypt_attachment_bytes(id, conversation_id, &body)
                        .map_err(StorageError::Encryption)?
                } else {
                    crate::crypto::escape_plaintext_attachment_bytes(&body)
                };
                Ok((sha256, data))
            };
            if byte_size as usize >= Self::ATTACHMENT_CRYPTO_OFFLOAD_BYTES {
                tokio::task::spawn_blocking(prepare)
                    .await
                    .map_err(|e| StorageError::Join(format!("attachment crypto task panicked: {e}")))??
            } else {
                prepare()?
            }
        };

        let att = Attachment {
            meta: AttachmentMeta {
                id,
                conversation_id,
                uploader_id,
                content_type,
                filename,
                byte_size,
                sha256,
                created_at,
            },
            data,
        };
        self.persist_prepared_attachment_with_quota(att, max_total_bytes)
            .await
    }

    /// Encrypts (or `MRAW\x01`-escapes) a pre-built attachment and persists it under quota.
    pub async fn create_attachment_with_quota(
        &self,
        mut att: Attachment,
        max_total_bytes: u64,
    ) -> StorageResult<AttachmentMeta> {
        if let Some(ref key_ring) = self.key_ring {
            att.data = key_ring
                .encrypt_attachment_bytes(att.meta.id, att.meta.conversation_id, &att.data)
                .map_err(StorageError::Encryption)?;
        } else {
            att.data = crate::crypto::escape_plaintext_attachment_bytes(&att.data);
        }
        self.persist_prepared_attachment_with_quota(att, max_total_bytes)
            .await
    }

    async fn persist_prepared_attachment_with_quota(
        &self,
        att: Attachment,
        max_total_bytes: u64,
    ) -> StorageResult<AttachmentMeta> {
        let this = self.clone();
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
        self.mirrored_read(
            "get_attachment_meta",
            || id.to_string(),
            self.postgres.get_attachment_meta(id),
            move |engine| ops::get_attachment_meta(engine, id),
        )
        .await
    }

    /// Reads an attachment from PostgreSQL and shadow-verifies both metadata and
    /// exact byte-for-byte stored payload equality against `db-engine` concurrently
    /// before decrypting for the caller. Raw bytes are always redacted in discrepancy telemetry.
    pub async fn get_attachment(&self, id: Uuid) -> StorageResult<Option<Attachment>> {
        let pg_val = if !self.mode.verifies_reads() {
            self.postgres.get_attachment(id).await?
        } else {
            let pg_fut = async {
                let t0 = Instant::now();
                let res = self.postgres.get_attachment(id).await;
                (res, t0.elapsed())
            };
            let custom_fut = self
                .custom_db
                .read_timed(move |engine| ops::get_attachment(engine, id));
            let ((pg_res, pg_elapsed), (mut custom_res, mut custom_elapsed)) =
                tokio::join!(pg_fut, custom_fut);
            let pg_val = pg_res?;
            if let Ok(ref custom_val) = custom_res
                && *custom_val != pg_val
            {
                let _ = self.custom_db.flush().await;
                let (retry_res, retry_elapsed) = self
                    .custom_db
                    .read_timed(move |engine| ops::get_attachment(engine, id))
                    .await;
                custom_res = retry_res;
                custom_elapsed = retry_elapsed;

                if let Ok(ref retry_val) = custom_res
                    && *retry_val != pg_val
                {
                    // A concurrent writer may be between PG commit and `enqueue_mirror_write`.
                    tokio::task::yield_now().await;
                    let _ = self.custom_db.flush().await;
                    let (retry2_res, retry2_elapsed) = self
                        .custom_db
                        .read_timed(move |engine| ops::get_attachment(engine, id))
                        .await;
                    custom_res = retry2_res;
                    custom_elapsed = retry2_elapsed;

                    if let Ok(ref retry2_val) = custom_res
                        && *retry2_val != pg_val
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let _ = self.custom_db.flush().await;
                        let (retry3_res, retry3_elapsed) = self
                            .custom_db
                            .read_timed(move |engine| ops::get_attachment(engine, id))
                            .await;
                        custom_res = retry3_res;
                        custom_elapsed = retry3_elapsed;
                    }
                }
            }
            self.record_redacted_read_verification(
                "get_attachment",
                id.to_string(),
                pg_elapsed,
                &pg_val,
                custom_elapsed,
                custom_res,
                |v| v.as_ref().map(redacted_attachment_summary),
                "custom db attachment metadata or raw bytes differed from postgres",
            );
            pg_val
        };

        match pg_val {
            Some(att) => Ok(Some(self.decrypt_attachment_async(att, false).await?)),
            None => Ok(None),
        }
    }

    /// Authorizes `user_id` to download `attachment_id` (checking membership, pre-join
    /// visibility, unlinked-uploader ownership, and optional `If-None-Match` ETag) and
    /// shadow-verifies both authorization outcome and raw stored bytes against `db-engine`
    /// concurrently before decrypting and SHA-256-verifying the payload.
    pub async fn get_attachment_for_user(
        &self,
        attachment_id: Uuid,
        user_id: Uuid,
        if_none_match: Option<&IfNoneMatch>,
    ) -> StorageResult<AttachmentAccess> {
        let access = if !self.mode.verifies_reads() {
            self.postgres
                .get_attachment_for_user(attachment_id, user_id, if_none_match)
                .await?
        } else {
            let tag_owned = if_none_match.cloned();
            let pg_fut = async {
                let t0 = Instant::now();
                let res = self
                    .postgres
                    .get_attachment_for_user(attachment_id, user_id, if_none_match)
                    .await;
                (res, t0.elapsed())
            };
            let tag_for_custom = tag_owned.clone();
            let custom_fut = self.custom_db.read_timed(move |engine| {
                ops::get_attachment_for_user(
                    engine,
                    attachment_id,
                    user_id,
                    tag_for_custom.as_ref(),
                )
            });
            let ((pg_res, pg_elapsed), (mut custom_res, mut custom_elapsed)) =
                tokio::join!(pg_fut, custom_fut);
            let pg_val = pg_res?;

            if let Ok(ref custom_val) = custom_res
                && *custom_val != pg_val
            {
                let _ = self.custom_db.flush().await;
                let tag_retry = tag_owned.clone();
                let (retry_res, retry_elapsed) = self
                    .custom_db
                    .read_timed(move |engine| {
                        ops::get_attachment_for_user(
                            engine,
                            attachment_id,
                            user_id,
                            tag_retry.as_ref(),
                        )
                    })
                    .await;
                custom_res = retry_res;
                custom_elapsed = retry_elapsed;

                if let Ok(ref retry_val) = custom_res
                    && *retry_val != pg_val
                {
                    tokio::task::yield_now().await;
                    let _ = self.custom_db.flush().await;
                    let tag_retry2 = tag_owned.clone();
                    let (retry2_res, retry2_elapsed) = self
                        .custom_db
                        .read_timed(move |engine| {
                            ops::get_attachment_for_user(
                                engine,
                                attachment_id,
                                user_id,
                                tag_retry2.as_ref(),
                            )
                        })
                        .await;
                    custom_res = retry2_res;
                    custom_elapsed = retry2_elapsed;

                    if let Ok(ref retry2_val) = custom_res
                        && *retry2_val != pg_val
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let _ = self.custom_db.flush().await;
                        let (retry3_res, retry3_elapsed) = self
                            .custom_db
                            .read_timed(move |engine| {
                                ops::get_attachment_for_user(
                                    engine,
                                    attachment_id,
                                    user_id,
                                    tag_owned.as_ref(),
                                )
                            })
                            .await;
                        custom_res = retry3_res;
                        custom_elapsed = retry3_elapsed;
                    }
                }
            }
            self.record_redacted_read_verification(
                "get_attachment",
                attachment_id.to_string(),
                pg_elapsed,
                &pg_val,
                custom_elapsed,
                custom_res,
                redacted_attachment_access_summary,
                "custom db attachment access, metadata, or raw bytes differed from postgres",
            );
            pg_val
        };

        match access {
            AttachmentAccess::Authorized(att) => Ok(AttachmentAccess::Authorized(
                self.decrypt_attachment_async(att, true).await?,
            )),
            other => Ok(other),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_redacted_read_verification<T, S>(
        &self,
        operation: &'static str,
        key_or_id: String,
        pg_elapsed: Duration,
        pg_val: &T,
        custom_elapsed: Duration,
        custom_res: StorageResult<T>,
        summarize: S,
        mismatch_details: &'static str,
    ) where
        T: PartialEq,
        S: Fn(&T) -> Option<serde_json::Value>,
    {
        // Compute multi-MiB equality, SHA-256 summaries, and warning logs outside the telemetry mutex.
        let event = match custom_res {
            Ok(custom_val) if custom_val == *pg_val => None,
            Ok(custom_val) => {
                let pg_summary = summarize(pg_val);
                let custom_summary = summarize(&custom_val);
                tracing::warn!(
                    operation,
                    key = %key_or_id,
                    "custom db attachment differed from postgres"
                );
                Some((
                    false,
                    DiscrepancyEvent {
                        timestamp: utc_now_micros(),
                        operation: operation.into(),
                        kind: DiscrepancyKind::ReadMismatch,
                        key_or_id,
                        details: mismatch_details.into(),
                        postgres_value: pg_summary,
                        custom_db_value: custom_summary,
                    },
                ))
            }
            Err(err) => {
                let pg_summary = summarize(pg_val);
                tracing::warn!(
                    operation,
                    key = %key_or_id,
                    error = %err,
                    "custom db shadow read failed"
                );
                Some((
                    true,
                    DiscrepancyEvent {
                        timestamp: utc_now_micros(),
                        operation: operation.into(),
                        kind: DiscrepancyKind::ReadError,
                        key_or_id,
                        details: err.to_string(),
                        postgres_value: pg_summary,
                        custom_db_value: None,
                    },
                ))
            }
        };

        let mut guard = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        guard.reads_checked += 1;
        guard.total_pg_read_us += pg_elapsed.as_micros();
        guard.total_custom_read_us += custom_elapsed.as_micros();
        match event {
            None => guard.reads_matched += 1,
            Some((false, discrepancy)) => {
                guard.read_mismatches += 1;
                guard.push_discrepancy(discrepancy);
            }
            Some((true, discrepancy)) => {
                guard.read_errors += 1;
                guard.push_discrepancy(discrepancy);
            }
        }
    }

    fn decrypt_message(&self, mut msg: Message) -> StorageResult<Message> {
        msg.body = decrypt_message_body_opt(
            self.key_ring.as_ref(),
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

    async fn decrypt_attachment_async(
        &self,
        mut att: Attachment,
        verify_sha256: bool,
    ) -> StorageResult<Attachment> {
        let len = att.data.len();
        let key_ring = self.key_ring.clone();
        let run = move || -> StorageResult<Attachment> {
            let data = std::mem::take(&mut att.data);
            att.data = decrypt_attachment_bytes_opt_owned(
                key_ring.as_ref(),
                att.meta.id,
                att.meta.conversation_id,
                data,
            )
            .map_err(StorageError::Encryption)?;
            if verify_sha256 && crate::models::sha256_hex(&att.data) != att.meta.sha256 {
                return Err(StorageError::Encryption(
                    "attachment integrity check failed".into(),
                ));
            }
            Ok(att)
        };
        if len >= Self::ATTACHMENT_CRYPTO_OFFLOAD_BYTES {
            tokio::task::spawn_blocking(run)
                .await
                .map_err(|e| StorageError::Join(format!("attachment decrypt task panicked: {e}")))?
        } else {
            run()
        }
    }

    /// Acquires the per-conversation ordering lock so PostgreSQL commit order and
    /// `db-engine` FIFO enqueue order are identical for every conversation.
    ///
    /// Uses weak references with drop-time cleanup and periodic pruning so idle
    /// keys never leak memory.
    async fn lock_conversation(&self, conversation_id: Uuid) -> KeyLockGuard {
        Self::lock_key(&self.conv_locks, conversation_id).await
    }

    /// Serializes per-user session and credential mutations so PostgreSQL commit
    /// order and `db-engine` FIFO enqueue order stay identical for every user.
    async fn lock_user(&self, user_id: Uuid) -> KeyLockGuard {
        Self::lock_key(&self.user_locks, user_id).await
    }

    async fn lock_key(locks: &KeyLockMap, key: Uuid) -> KeyLockGuard {
        let mutex = {
            let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= 1024 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(key, Arc::downgrade(&fresh));
                fresh
            }
        };
        let guard = mutex.lock_owned().await;
        KeyLockGuard {
            key,
            locks: Arc::clone(locks),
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

    /// Executes the authoritative PostgreSQL read and `db-engine` shadow read
    /// concurrently via `tokio::join!` so shadow verification overlaps PG network RTT
    /// instead of adding sequential latency.
    async fn mirrored_read<T, K, PgFut, F>(
        &self,
        operation: &'static str,
        key_or_id: K,
        pg_fut: PgFut,
        f: F,
    ) -> StorageResult<T>
    where
        T: PartialEq + Serialize + Send + 'static,
        K: FnOnce() -> String,
        PgFut: Future<Output = StorageResult<T>>,
        F: Fn(&Engine) -> StorageResult<T> + Clone + Send + 'static,
    {
        if !self.mode.verifies_reads() {
            return pg_fut.await;
        }
        let pg_timed = async {
            let t0 = Instant::now();
            let res = pg_fut.await;
            (res, t0.elapsed())
        };
        let custom_timed = self.custom_db.read_timed(f.clone());
        let ((pg_res, pg_elapsed), (mut custom_res, mut custom_elapsed)) =
            tokio::join!(pg_timed, custom_timed);
        let pg_val = pg_res?;
        if let Ok(ref custom_val) = custom_res
            && *custom_val != pg_val
        {
            // Fast-path lock-free reads can briefly observe pre-write state in
            // `MirrorMode::Async` (read-after-write before the worker applies
            // the enqueued job), during concurrent `MirrorMode::Sync` writes
            // (committed to PG while queued for `fsync`), or across a concurrent
            // multi-key `WriteBatch`. Flush pending writes and retry once before
            // recording a discrepancy.
            let _ = self.custom_db.flush().await;
            let (retry_res, retry_elapsed) = self.custom_db.read_timed(f.clone()).await;
            custom_res = retry_res;
            custom_elapsed = retry_elapsed;

            // Concurrent writers can commit in PostgreSQL moments before
            // `enqueue_mirror_write` submits to the worker channel; yield once
            // and flush, then retry after a brief backoff if still mismatched.
            if let Ok(ref retry_val) = custom_res
                && *retry_val != pg_val
            {
                tokio::task::yield_now().await;
                let _ = self.custom_db.flush().await;
                let (retry2_res, retry2_elapsed) = self.custom_db.read_timed(f.clone()).await;
                custom_res = retry2_res;
                custom_elapsed = retry2_elapsed;

                if let Ok(ref retry2_val) = custom_res
                    && *retry2_val != pg_val
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let _ = self.custom_db.flush().await;
                    let (retry3_res, retry3_elapsed) = self.custom_db.read_timed(f).await;
                    custom_res = retry3_res;
                    custom_elapsed = retry3_elapsed;
                }
            }
        }
        verify_read(
            &self.telemetry,
            operation,
            key_or_id(),
            pg_elapsed,
            &pg_val,
            custom_elapsed,
            custom_res,
        );
        Ok(pg_val)
    }
}

fn redacted_attachment_access_summary(access: &AttachmentAccess) -> Option<serde_json::Value> {
    match access {
        AttachmentAccess::NotFound => Some(serde_json::json!({ "status": "not_found" })),
        AttachmentAccess::NotMember => Some(serde_json::json!({ "status": "not_member" })),
        AttachmentAccess::BeforeJoin => Some(serde_json::json!({ "status": "before_join" })),
        AttachmentAccess::UnlinkedForbidden => {
            Some(serde_json::json!({ "status": "unlinked_forbidden" }))
        }
        AttachmentAccess::NotModified(meta) => Some(serde_json::json!({
            "status": "not_modified",
            "id": meta.id,
            "sha256": meta.sha256,
        })),
        AttachmentAccess::Authorized(att) => Some(redacted_attachment_summary(att)),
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


use std::time::Instant;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{
    ConversationKeyEnvelope, NewKeyEnvelope, UserDevice, UserE2eeBundle, UserIdentity,
    UserKeyBackup, truncate_to_utc_micros, utc_now_micros,
};
use crate::storage::custom_db::{MirrorWrite, ops};
use crate::storage::{
    BackupUpsertResult, DiscrepancyEvent, DiscrepancyKind, EpochRotationResult,
    IdentityUpsertResult, StorageResult,
};

use super::telemetry::redacted_backup_summary;
use super::{MirroredStore, detached};

impl MirroredStore {
    // ---- E2EE Root Identities ----

    pub async fn upsert_user_identity(
        &self,
        user_id: Uuid,
        identity_pub: String,
        reset: bool,
        now: OffsetDateTime,
    ) -> StorageResult<IdentityUpsertResult> {
        let this = self.clone();
        let now = truncate_to_utc_micros(now);
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let result = this
                .postgres
                .upsert_user_identity(user_id, &identity_pub, reset, now)
                .await?;
            let pg_elapsed = t0.elapsed();

            let pending = this
                .enqueue_mirror_write(MirrorWrite::PutUserIdentity {
                    identity: result.identity.clone(),
                    revoked_devices: result.revoked_devices.clone(),
                    evicted_device_ids: result.evicted_device_ids.clone(),
                    evicted_envelopes: result.evicted_envelopes.clone(),
                    delete_backup: result.deleted_backup,
                })
                .await;
            drop(_lock);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "upsert_user_identity",
                    user_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(result)
        })
        .await
    }

    pub async fn get_user_identity(&self, user_id: Uuid) -> StorageResult<Option<UserIdentity>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_user_identity(user_id).await?;
        let pg_elapsed = t0.elapsed();

        self.shadow_read(
            "get_user_identity",
            || user_id.to_string(),
            pg_elapsed,
            &pg_val,
            move |engine| ops::get_user_identity(engine, user_id),
        )
        .await;
        Ok(pg_val)
    }

    /// Lightweight co-member lookup for E2EE peer lifecycle broadcasts (avoids
    /// unread counts, last-message decryption, and shadow reads).
    pub async fn list_e2ee_peer_user_ids(&self, user_id: Uuid) -> StorageResult<Vec<Uuid>> {
        self.postgres.list_e2ee_peer_user_ids(user_id).await
    }

    // ---- E2EE Cross-Signed Devices & Public Bundles ----

    pub async fn register_user_device(&self, mut device: UserDevice) -> StorageResult<UserDevice> {
        device.created_at = truncate_to_utc_micros(device.created_at);
        device.revoked_at = device.revoked_at.map(truncate_to_utc_micros);
        let this = self.clone();
        detached(async move {
            let _lock = this.lock_user(device.user_id).await;
            let t0 = Instant::now();
            let reg = this.postgres.register_user_device(&device).await?;
            let pg_elapsed = t0.elapsed();

            let pending = this
                .enqueue_mirror_write(MirrorWrite::PutUserDevice {
                    device: reg.device.clone(),
                    evicted_device_ids: reg.evicted_device_ids,
                    evicted_envelopes: reg.evicted_envelopes,
                })
                .await;
            drop(_lock);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "register_user_device",
                    reg.device.device_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(reg.device)
        })
        .await
    }

    pub async fn get_user_device(&self, device_id: Uuid) -> StorageResult<Option<UserDevice>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_user_device(device_id).await?;
        let pg_elapsed = t0.elapsed();

        self.shadow_read(
            "get_user_device",
            || device_id.to_string(),
            pg_elapsed,
            &pg_val,
            move |engine| ops::get_user_device(engine, device_id),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn list_user_devices(
        &self,
        user_id: Uuid,
        include_revoked: bool,
    ) -> StorageResult<Vec<UserDevice>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .list_user_devices(user_id, include_revoked)
            .await?;
        let pg_elapsed = t0.elapsed();

        self.shadow_read(
            "list_user_devices",
            || user_id.to_string(),
            pg_elapsed,
            &pg_val,
            move |engine| ops::list_user_devices(engine, user_id, include_revoked),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn list_users_e2ee_bundles(
        &self,
        user_ids: Vec<Uuid>,
    ) -> StorageResult<Vec<UserE2eeBundle>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.list_users_e2ee_bundles(&user_ids).await?;
        let pg_elapsed = t0.elapsed();

        let count = user_ids.len();
        self.shadow_read(
            "list_users_e2ee_bundles",
            || format!("batch:{count}"),
            pg_elapsed,
            &pg_val,
            move |engine| ops::list_users_e2ee_bundles(engine, &user_ids),
        )
        .await;
        Ok(pg_val)
    }

    pub async fn revoke_user_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> StorageResult<Option<UserDevice>> {
        let this = self.clone();
        let revoked_at = truncate_to_utc_micros(revoked_at);
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let updated = this
                .postgres
                .revoke_user_device(user_id, device_id, revoked_at)
                .await?;
            let pg_elapsed = t0.elapsed();

            let pending = match &updated {
                Some(dev) => {
                    this.enqueue_mirror_write(MirrorWrite::PutUserDevice {
                        device: dev.clone(),
                        evicted_device_ids: Vec::new(),
                        evicted_envelopes: Vec::new(),
                    })
                    .await
                }
                None => None,
            };
            drop(_lock);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "revoke_user_device",
                    device_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(updated)
        })
        .await
    }

    // ---- Conversation E2EE Epochs & Envelopes ----

    #[allow(clippy::too_many_arguments)]
    pub async fn create_conversation_e2ee_epoch(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        sender_device_id: Uuid,
        expected_current_epoch: i32,
        new_epoch_envelopes: Vec<NewKeyEnvelope>,
        historical_envelopes: Vec<NewKeyEnvelope>,
        now: OffsetDateTime,
    ) -> StorageResult<EpochRotationResult> {
        let this = self.clone();
        let now = truncate_to_utc_micros(now);
        detached(async move {
            let _lock = this.lock_conversation(conversation_id).await;
            let t0 = Instant::now();
            let result = this
                .postgres
                .create_conversation_e2ee_epoch(
                    conversation_id,
                    actor_id,
                    sender_device_id,
                    expected_current_epoch,
                    &new_epoch_envelopes,
                    &historical_envelopes,
                    now,
                )
                .await?;
            let pg_elapsed = t0.elapsed();

            let pending = this
                .enqueue_mirror_write(MirrorWrite::PutConversationE2eeEpoch {
                    conversation: result.conversation.clone(),
                    envelopes: result.inserted_envelopes.clone(),
                })
                .await;
            drop(_lock);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "create_conversation_e2ee_epoch",
                    format!("{conversation_id}:{}", result.conversation.current_e2ee_epoch),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(result)
        })
        .await
    }

    pub async fn insert_conversation_e2ee_envelopes(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        sender_device_id: Uuid,
        envelopes: Vec<NewKeyEnvelope>,
        now: OffsetDateTime,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        let this = self.clone();
        let now = truncate_to_utc_micros(now);
        detached(async move {
            let _lock = this.lock_conversation(conversation_id).await;
            let t0 = Instant::now();
            let inserted = this
                .postgres
                .insert_conversation_e2ee_envelopes(
                    conversation_id,
                    actor_id,
                    sender_device_id,
                    &envelopes,
                    now,
                )
                .await?;
            let pg_elapsed = t0.elapsed();

            let pending = if inserted.is_empty() {
                None
            } else {
                this.enqueue_mirror_write(MirrorWrite::PutConversationE2eeEnvelopes(
                    inserted.clone(),
                ))
                .await
            };
            drop(_lock);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "insert_conversation_e2ee_envelopes",
                    conversation_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(inserted)
        })
        .await
    }

    pub async fn list_conversation_e2ee_envelopes_for_device(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        target_device_id: Uuid,
        after_epoch: i32,
        limit: usize,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        let t0 = Instant::now();
        let pg_val = self
            .postgres
            .list_conversation_e2ee_envelopes_for_device(
                conversation_id,
                actor_id,
                target_device_id,
                after_epoch,
                limit,
            )
            .await?;
        let pg_elapsed = t0.elapsed();

        self.shadow_read(
            "list_conversation_e2ee_envelopes_for_device",
            || format!("{conversation_id}:{target_device_id}"),
            pg_elapsed,
            &pg_val,
            move |engine| {
                ops::list_conversation_e2ee_envelopes_for_device(
                    engine,
                    conversation_id,
                    actor_id,
                    target_device_id,
                    after_epoch,
                    limit,
                )
            },
        )
        .await;
        Ok(pg_val)
    }

    // ---- Recovery Key Backups ----

    pub async fn upsert_user_key_backup(
        &self,
        user_id: Uuid,
        expected_version: i64,
        nonce: String,
        ciphertext: Vec<u8>,
        now: OffsetDateTime,
    ) -> StorageResult<BackupUpsertResult> {
        let this = self.clone();
        let now = truncate_to_utc_micros(now);
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let result = this
                .postgres
                .upsert_user_key_backup(user_id, expected_version, &nonce, &ciphertext, now)
                .await?;
            let pg_elapsed = t0.elapsed();

            let pending = this
                .enqueue_mirror_write(MirrorWrite::PutUserKeyBackup(result.backup.clone()))
                .await;
            drop(_lock);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "upsert_user_key_backup",
                    user_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(result)
        })
        .await
    }

    pub async fn get_user_key_backup(&self, user_id: Uuid) -> StorageResult<Option<UserKeyBackup>> {
        let t0 = Instant::now();
        let pg_val = self.postgres.get_user_key_backup(user_id).await?;
        let pg_elapsed = t0.elapsed();

        if self.mode.verifies_reads() {
            let (mut custom_res, mut custom_elapsed) = self
                .custom_db
                .read_timed(move |engine| ops::get_user_key_backup(engine, user_id))
                .await;
            let needs_retry = match &custom_res {
                Ok(custom_val) => *custom_val != pg_val,
                // Retry once after flush on transient two-key torn reads (PR33-M5).
                Err(_) => true,
            };
            if needs_retry {
                let _ = self.custom_db.flush().await;
                let (retry_res, retry_elapsed) = self
                    .custom_db
                    .read_timed(move |engine| ops::get_user_key_backup(engine, user_id))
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
                        let pg_summary = pg_val.as_ref().map(redacted_backup_summary);
                        let custom_summary = custom_val.as_ref().map(redacted_backup_summary);
                        tracing::warn!(
                            operation = "get_user_key_backup",
                            key = %user_id,
                            "custom db e2ee backup differed from postgres"
                        );
                        guard.push_discrepancy(DiscrepancyEvent {
                            timestamp: utc_now_micros(),
                            operation: "get_user_key_backup".into(),
                            kind: DiscrepancyKind::ReadMismatch,
                            key_or_id: user_id.to_string(),
                            details: "custom db e2ee backup metadata or ciphertext differed from postgres".into(),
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
                        operation = "get_user_key_backup",
                        key = %user_id,
                        error = %err,
                        "custom db shadow read failed"
                    );
                    guard.push_discrepancy(DiscrepancyEvent {
                        timestamp: utc_now_micros(),
                        operation: "get_user_key_backup".into(),
                        kind: DiscrepancyKind::ReadError,
                        key_or_id: user_id.to_string(),
                        details: err.to_string(),
                        postgres_value: pg_val.as_ref().map(redacted_backup_summary),
                        custom_db_value: None,
                    });
                }
            }
        }
        Ok(pg_val)
    }

    pub async fn delete_user_key_backup(&self, user_id: Uuid) -> StorageResult<bool> {
        let this = self.clone();
        detached(async move {
            let _lock = this.lock_user(user_id).await;
            let t0 = Instant::now();
            let deleted = this.postgres.delete_user_key_backup(user_id).await?;
            let pg_elapsed = t0.elapsed();

            let pending = if deleted {
                this.enqueue_mirror_write(MirrorWrite::DeleteUserKeyBackup(user_id))
                    .await
            } else {
                None
            };
            drop(_lock);

            if let Some(pending) = pending {
                this.finish_mirror_write(
                    "delete_user_key_backup",
                    user_id.to_string(),
                    pg_elapsed,
                    pending,
                )
                .await;
            }
            Ok(deleted)
        })
        .await
    }
}

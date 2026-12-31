use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::models::sha256_hex;
use crate::storage::custom_db::MirrorWrite;
use crate::storage::{ReencryptReport, StorageError, StorageResult};

use super::telemetry::record_write;
use super::{MirroredStore, detached};

/// Sets `cancelled` to `true` if the caller's future is dropped (e.g. HTTP timeout or
/// client disconnect) so the detached batch stops cleanly between rows without ever
/// leaving a PostgreSQL commit unmirrored in `db-engine`.
struct CancelOnDrop {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl CancelOnDrop {
    fn new(flag: Arc<AtomicBool>) -> Self {
        Self { flag, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
}

impl MirroredStore {
    /// Re-encrypts up to `max_messages` messages and `max_attachments` attachments that are
    /// not yet encrypted under the active key ID in `self.key_ring`, mirroring every updated
    /// ciphertext 1-for-1 into `db-engine` so PostgreSQL and `db-engine` stay byte-for-byte
    /// identical in [`MirroredStore::run_full_audit`].
    ///
    /// Mutually exclusive with [`MirroredStore::run_full_audit`] and other re-encryption
    /// batches; a concurrent call fails fast with `StorageError::Conflict(...)` (HTTP 409).
    /// Passing `(0, 0)` performs a read-only progress check returning remaining counts.
    ///
    /// Rows that fail decryption or SHA-256 verification are quarantined (skipped without
    /// modifying either store) so a single corrupt row cannot block healthy rows from rotating;
    /// `done` remains `false` whenever any rows were skipped.
    ///
    /// When the final rows finish rotating (`done == true`) and mirroring is enabled, triggers
    /// an online `db-engine` compaction once (only when this call actually rotated, healed, or
    /// pruned rows) to reclaim superseded frames from `messenger_custom.db`.
    pub async fn reencrypt_at_rest_batch(
        &self,
        max_messages: usize,
        max_attachments: usize,
    ) -> StorageResult<ReencryptReport> {
        let Some(key_ring) = self.key_ring.clone() else {
            return Err(StorageError::InvalidInput(
                "encryption at rest is not configured; set DATA_ENCRYPTION_KEYS or DATA_ENCRYPTION_KEY"
                    .into(),
            ));
        };

        // Read-only progress probe: avoid O(N) custom_db rescans while PostgreSQL still has
        // unrotated rows or while another maintenance batch holds the permit.
        if max_messages == 0 && max_attachments == 0 {
            let active_key_id = key_ring.active_kid().to_string();
            let msg_prefix = key_ring.active_message_prefix();
            let att_prefix = key_ring.active_attachment_prefix();
            let skipped_msg_ids: Vec<uuid::Uuid> = self
                .reencrypt_skipped_msgs
                .lock()
                .map(|g| g.iter().copied().collect())
                .unwrap_or_default();
            let skipped_att_ids: Vec<uuid::Uuid> = self
                .reencrypt_skipped_atts
                .lock()
                .map(|g| g.iter().copied().collect())
                .unwrap_or_default();
            let pg_rem_msgs = self
                .postgres
                .count_messages_needing_reencrypt(&msg_prefix, &skipped_msg_ids)
                .await?;
            let pg_rem_atts = self
                .postgres
                .count_attachments_needing_reencrypt(&att_prefix, &skipped_att_ids)
                .await?;

            let probe_permit = self.maintenance_permit.clone().try_acquire_owned().ok();
            let (remaining_messages, remaining_attachments) =
                if self.mode.mirrors_writes() && probe_permit.is_some() {
                    let custom_rem_msgs = if pg_rem_msgs == 0 {
                        let skip_set: std::collections::HashSet<_> =
                            skipped_msg_ids.iter().copied().collect();
                        self.custom_db
                            .list_unrotated_message_ids(msg_prefix)
                            .await?
                            .into_iter()
                            .filter(|id| !skip_set.contains(id))
                            .count() as u64
                    } else {
                        0
                    };
                    let custom_rem_atts = if pg_rem_atts == 0 {
                        let skip_set: std::collections::HashSet<_> =
                            skipped_att_ids.iter().copied().collect();
                        self.custom_db
                            .list_unrotated_attachment_ids(att_prefix)
                            .await?
                            .into_iter()
                            .filter(|id| !skip_set.contains(id))
                            .count() as u64
                    } else {
                        0
                    };
                    (
                        pg_rem_msgs.max(custom_rem_msgs),
                        pg_rem_atts.max(custom_rem_atts),
                    )
                } else {
                    (pg_rem_msgs, pg_rem_atts)
                };
            let done = probe_permit.is_some()
                && remaining_messages == 0
                && remaining_attachments == 0
                && skipped_msg_ids.is_empty()
                && skipped_att_ids.is_empty();
            return Ok(ReencryptReport {
                active_key_id,
                messages_reencrypted: 0,
                attachments_reencrypted: 0,
                healed_messages: 0,
                healed_attachments: 0,
                skipped_messages: skipped_msg_ids.len(),
                skipped_attachments: skipped_att_ids.len(),
                orphans_removed: 0,
                remaining_messages,
                remaining_attachments,
                done,
            });
        }

        let permit = self
            .maintenance_permit
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                StorageError::Conflict(
                    "storage audit or re-encryption already in progress".into(),
                )
            })?;

        let cancelled = Arc::new(AtomicBool::new(false));
        let mut cancel_guard = CancelOnDrop::new(Arc::clone(&cancelled));
        let this = self.clone();

        let result = detached(async move {
            let _permit = permit;
            let active_key_id = key_ring.active_kid().to_string();
            let msg_prefix = key_ring.active_message_prefix();
            let att_prefix = key_ring.active_attachment_prefix();

            let mut messages_reencrypted = 0usize;
            let mut skipped_messages_this_batch = 0usize;
            if max_messages > 0 {
                let exclude_msgs: Vec<uuid::Uuid> = this
                    .reencrypt_skipped_msgs
                    .lock()
                    .map(|g| g.iter().copied().collect())
                    .unwrap_or_default();
                let candidates = this
                    .postgres
                    .list_messages_needing_reencrypt(&msg_prefix, &exclude_msgs, max_messages)
                    .await?;
                for (msg_id, conv_id, old_body) in candidates {
                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }
                    if key_ring.is_message_on_active_key(&old_body) {
                        continue;
                    }
                    let plaintext = match key_ring.decrypt_message_body(msg_id, conv_id, &old_body)
                    {
                        Ok(plain) => Zeroizing::new(plain),
                        Err(err) => {
                            tracing::error!(
                                message_id = %msg_id,
                                error = %err,
                                "skipping undecryptable message during at-rest re-encryption"
                            );
                            if let Ok(mut guard) = this.reencrypt_skipped_msgs.lock() {
                                guard.insert(msg_id);
                            }
                            skipped_messages_this_batch += 1;
                            continue;
                        }
                    };
                    let new_body = key_ring
                        .encrypt_message_body(msg_id, conv_id, &plaintext)
                        .map_err(StorageError::Encryption)?;
                    drop(plaintext);

                    let conv_guard = this.lock_conversation(conv_id).await;
                    let t0 = Instant::now();
                    let updated = this
                        .postgres
                        .update_message_body_if_matches(msg_id, &old_body, &new_body)
                        .await?;
                    let pg_elapsed = t0.elapsed();

                    if !updated {
                        drop(conv_guard);
                        continue;
                    }

                    let pending = this
                        .enqueue_mirror_write(MirrorWrite::ReencryptMessage {
                            message_id: msg_id,
                            new_body,
                        })
                        .await;
                    drop(conv_guard);

                    if let Some(pending) = pending {
                        let (res, custom_elapsed) = pending.wait().await;
                        let is_err = res.is_err();
                        let err_msg = res.as_ref().err().map(ToString::to_string);
                        record_write(
                            &this.telemetry,
                            "reencrypt_message",
                            msg_id.to_string(),
                            pg_elapsed,
                            custom_elapsed,
                            res,
                        );
                        if is_err {
                            return Err(StorageError::CustomDb(format!(
                                "failed to mirror re-encrypted message '{msg_id}': {}",
                                err_msg.unwrap_or_default()
                            )));
                        }
                    }
                    messages_reencrypted += 1;
                }
            }

            let mut attachments_reencrypted = 0usize;
            let mut skipped_attachments_this_batch = 0usize;
            if max_attachments > 0 && !cancelled.load(Ordering::Acquire) {
                let exclude_atts: Vec<uuid::Uuid> = this
                    .reencrypt_skipped_atts
                    .lock()
                    .map(|g| g.iter().copied().collect())
                    .unwrap_or_default();
                let att_ids = this
                    .postgres
                    .list_attachment_ids_needing_reencrypt(&att_prefix, &exclude_atts, max_attachments)
                    .await?;
                for att_id in att_ids {
                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(att) = this.postgres.get_attachment(att_id).await? else {
                        continue;
                    };
                    if key_ring.is_attachment_on_active_key(&att.data) {
                        continue;
                    }

                    // Offload CPU-heavy SHA-256 + AES-256-GCM decrypt/encrypt to Tokio's
                    // blocking pool so live chat/WS traffic is not stalled, and zeroize
                    // decrypted image bytes immediately after re-encryption.
                    let ring_clone = key_ring.clone();
                    let meta_id = att.meta.id;
                    let conv_id = att.meta.conversation_id;
                    let expected_plain_sha = att.meta.sha256;
                    let old_data = att.data;
                    let crypto_res = tokio::task::spawn_blocking(move || {
                        let old_sha: [u8; 32] = Sha256::digest(&old_data).into();
                        let plaintext = Zeroizing::new(
                            ring_clone
                                .decrypt_attachment_bytes(meta_id, conv_id, &old_data)
                                .map_err(StorageError::Encryption)?,
                        );
                        drop(old_data);
                        if sha256_hex(&plaintext) != expected_plain_sha {
                            return Err(StorageError::Encryption(format!(
                                "attachment '{meta_id}' failed SHA-256 integrity check before re-encryption"
                            )));
                        }
                        let reencrypted = ring_clone
                            .encrypt_attachment_bytes(meta_id, conv_id, &plaintext)
                            .map_err(StorageError::Encryption)?;
                        drop(plaintext);
                        Ok::<([u8; 32], Vec<u8>), StorageError>((old_sha, reencrypted))
                    })
                    .await
                    .map_err(|e| {
                        StorageError::Join(format!("attachment re-encryption task failed: {e}"))
                    })?;

                    let (old_data_sha256, new_data) = match crypto_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::error!(
                                attachment_id = %meta_id,
                                error = %err,
                                "skipping undecryptable or corrupted attachment during at-rest re-encryption"
                            );
                            if let Ok(mut guard) = this.reencrypt_skipped_atts.lock() {
                                guard.insert(meta_id);
                            }
                            skipped_attachments_this_batch += 1;
                            continue;
                        }
                    };

                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }

                    let t0 = Instant::now();
                    let updated = this
                        .postgres
                        .update_attachment_data_if_sha256_matches(
                            meta_id,
                            &old_data_sha256,
                            &new_data,
                        )
                        .await?;
                    let pg_elapsed = t0.elapsed();

                    if !updated {
                        continue;
                    }

                    let pending = this
                        .enqueue_mirror_write(MirrorWrite::ReencryptAttachment {
                            attachment_id: meta_id,
                            new_data,
                        })
                        .await;
                    if let Some(pending) = pending {
                        let (res, custom_elapsed) = pending.wait().await;
                        let is_err = res.is_err();
                        let err_msg = res.as_ref().err().map(ToString::to_string);
                        record_write(
                            &this.telemetry,
                            "reencrypt_attachment",
                            meta_id.to_string(),
                            pg_elapsed,
                            custom_elapsed,
                            res,
                        );
                        if is_err {
                            return Err(StorageError::CustomDb(format!(
                                "failed to mirror re-encrypted attachment '{meta_id}': {}",
                                err_msg.unwrap_or_default()
                            )));
                        }
                    }
                    attachments_reencrypted += 1;
                }
            }

            let skipped_msg_ids: Vec<uuid::Uuid> = this
                .reencrypt_skipped_msgs
                .lock()
                .map(|g| g.iter().copied().collect())
                .unwrap_or_default();
            let skipped_att_ids: Vec<uuid::Uuid> = this
                .reencrypt_skipped_atts
                .lock()
                .map(|g| g.iter().copied().collect())
                .unwrap_or_default();
            let pg_rem_msgs = this
                .postgres
                .count_messages_needing_reencrypt(&msg_prefix, &skipped_msg_ids)
                .await?;
            let pg_rem_atts = this
                .postgres
                .count_attachments_needing_reencrypt(&att_prefix, &skipped_att_ids)
                .await?;

            // Single-pass `db-engine` heal & orphan cleanup: only scan `db-engine` once
            // PostgreSQL has finished rotating that table (avoiding O(N^2) rescans on
            // intermediate batches and computing remaining counts from the same single pass).
            let mut healed_messages = 0usize;
            let mut healed_attachments = 0usize;
            let mut orphans_removed = 0usize;
            let mut custom_rem_msgs = 0u64;
            let mut custom_rem_atts = 0u64;
            let mirrors_writes = this.mode.mirrors_writes();
            let mut checked_custom_msgs = !mirrors_writes;
            let mut checked_custom_atts = !mirrors_writes;

            if mirrors_writes && !cancelled.load(Ordering::Acquire) {
                let _ = this.custom_db.flush().await;

                if pg_rem_msgs == 0 {
                    let skip_set: std::collections::HashSet<_> =
                        skipped_msg_ids.iter().copied().collect();
                    let lag_msgs: Vec<_> = this
                        .custom_db
                        .list_unrotated_message_ids(msg_prefix)
                        .await?
                        .into_iter()
                        .filter(|id| !skip_set.contains(id))
                        .collect();
                    let total_lag = lag_msgs.len();
                    let budget = max_messages.saturating_sub(messages_reencrypted);
                    let mut processed = 0usize;
                    for msg_id in lag_msgs.into_iter().take(budget) {
                        if cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let t0 = Instant::now();
                        let Some(pg_msg) = this.postgres.get_message(msg_id).await? else {
                            let pending = this
                                .enqueue_mirror_write(MirrorWrite::DeleteOrphanMessage {
                                    message_id: msg_id,
                                })
                                .await;
                            if let Some(pending) = pending {
                                let (res, _) = pending.wait().await;
                                res?;
                            }
                            orphans_removed += 1;
                            processed += 1;
                            continue;
                        };
                        let pg_elapsed = t0.elapsed();
                        if !key_ring.is_message_on_active_key(&pg_msg.body) {
                            continue;
                        }
                        let conv_guard = this.lock_conversation(pg_msg.conversation_id).await;
                        let pending = this
                            .enqueue_mirror_write(MirrorWrite::ReencryptMessage {
                                message_id: msg_id,
                                new_body: pg_msg.body,
                            })
                            .await;
                        drop(conv_guard);
                        if let Some(pending) = pending {
                            let (res, custom_elapsed) = pending.wait().await;
                            let is_err = res.is_err();
                            let err_msg = res.as_ref().err().map(ToString::to_string);
                            record_write(
                                &this.telemetry,
                                "reencrypt_message_heal",
                                msg_id.to_string(),
                                pg_elapsed,
                                custom_elapsed,
                                res,
                            );
                            if is_err {
                                return Err(StorageError::CustomDb(format!(
                                    "failed to heal mirrored message '{msg_id}': {}",
                                    err_msg.unwrap_or_default()
                                )));
                            }
                        }
                        messages_reencrypted += 1;
                        healed_messages += 1;
                        processed += 1;
                    }
                    custom_rem_msgs = total_lag.saturating_sub(processed) as u64;
                    checked_custom_msgs = true;
                }

                if pg_rem_atts == 0 && !cancelled.load(Ordering::Acquire) {
                    let skip_set: std::collections::HashSet<_> =
                        skipped_att_ids.iter().copied().collect();
                    let lag_atts: Vec<_> = this
                        .custom_db
                        .list_unrotated_attachment_ids(att_prefix)
                        .await?
                        .into_iter()
                        .filter(|id| !skip_set.contains(id))
                        .collect();
                    let total_lag = lag_atts.len();
                    let budget = max_attachments.saturating_sub(attachments_reencrypted);
                    let mut processed = 0usize;
                    for att_id in lag_atts.into_iter().take(budget) {
                        if cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let t0 = Instant::now();
                        let Some(pg_att) = this.postgres.get_attachment(att_id).await? else {
                            let pending = this
                                .enqueue_mirror_write(MirrorWrite::DeleteOrphanAttachment {
                                    attachment_id: att_id,
                                })
                                .await;
                            if let Some(pending) = pending {
                                let (res, _) = pending.wait().await;
                                res?;
                            }
                            orphans_removed += 1;
                            processed += 1;
                            continue;
                        };
                        let pg_elapsed = t0.elapsed();
                        if !key_ring.is_attachment_on_active_key(&pg_att.data) {
                            continue;
                        }
                        let pending = this
                            .enqueue_mirror_write(MirrorWrite::ReencryptAttachment {
                                attachment_id: att_id,
                                new_data: pg_att.data,
                            })
                            .await;
                        if let Some(pending) = pending {
                            let (res, custom_elapsed) = pending.wait().await;
                            let is_err = res.is_err();
                            let err_msg = res.as_ref().err().map(ToString::to_string);
                            record_write(
                                &this.telemetry,
                                "reencrypt_attachment_heal",
                                att_id.to_string(),
                                pg_elapsed,
                                custom_elapsed,
                                res,
                            );
                            if is_err {
                                return Err(StorageError::CustomDb(format!(
                                    "failed to heal mirrored attachment '{att_id}': {}",
                                    err_msg.unwrap_or_default()
                                )));
                            }
                        }
                        attachments_reencrypted += 1;
                        healed_attachments += 1;
                        processed += 1;
                    }
                    custom_rem_atts = total_lag.saturating_sub(processed) as u64;
                    checked_custom_atts = true;
                }
            }

            let was_cancelled = cancelled.load(Ordering::Acquire);
            let remaining_messages = pg_rem_msgs.max(custom_rem_msgs);
            let remaining_attachments = pg_rem_atts.max(custom_rem_atts);
            let total_skipped_msgs = skipped_msg_ids.len().max(skipped_messages_this_batch);
            let total_skipped_atts = skipped_att_ids.len().max(skipped_attachments_this_batch);
            let done = !was_cancelled
                && checked_custom_msgs
                && checked_custom_atts
                && remaining_messages == 0
                && remaining_attachments == 0
                && total_skipped_msgs == 0
                && total_skipped_atts == 0;

            // Compact `db-engine` once when this batch finishes rotating/healing/pruning
            // the final remaining rows (never on subsequent no-op calls after `done`).
            if done
                && mirrors_writes
                && (messages_reencrypted > 0 || attachments_reencrypted > 0 || orphans_removed > 0)
            {
                this.custom_db.compact().await?;
            }

            Ok(ReencryptReport {
                active_key_id,
                messages_reencrypted,
                attachments_reencrypted,
                healed_messages,
                healed_attachments,
                skipped_messages: total_skipped_msgs,
                skipped_attachments: total_skipped_atts,
                orphans_removed,
                remaining_messages,
                remaining_attachments,
                done,
            })
        })
        .await;

        cancel_guard.disarm();
        result
    }
}
